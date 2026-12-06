//! Streaming `cargo --message-format=json` tracker with strict raw validation & ordered state.

use super::{
    FailureHints,
    ansi::{clean_single_segment, has_disallowed_control},
    envelope::truncate_utf8,
    hints::cap_field,
    json_parse::{JsonValue, parse_json},
};
use std::collections::HashMap;

const MAX_RENDERED_LINES: usize = 300;
const MAX_ANCHOR_TEXT_BYTES: usize = 200;

pub(crate) enum CargoLineResult {
    PlainText,
    BenignJson,
    FailureJson {
        rendered_lines: Vec<String>,
        anchor_text: String,
        priority: u8,
    },
    UnknownOrMalformedJson,
}

pub(crate) enum CargoFinal {
    NotCargo,
    ResolvedClean,
    ResolvedError {
        failure: FailureHints,
        rendered_lines: Vec<String>,
        anchor_line: usize,
        anchor_text: String,
    },
    Unresolved {
        has_failure: bool,
        fallback_failure: FailureHints,
        rendered_truncated: bool,
        field_clipped: bool,
    },
}

struct PrimaryError {
    failure: FailureHints,
    line_no: usize,
    anchor_text: String,
    rendered_lines: Vec<String>,
    has_usable_content: bool,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum TerminalBuild {
    #[default]
    None,
    Succeeded,
    Failed,
}

#[derive(Default)]
pub(crate) struct CargoJsonTracker {
    saw_cargo_json: bool,
    terminal_build: TerminalBuild,
    build_finished_count: usize,
    ever_failed_build: bool,
    saw_failure_note: bool,
    saw_ice: bool,
    saw_unknown_or_malformed: bool,
    saw_plain_text: bool,
    error_count: usize,
    specific_error_count: usize,
    primary_error: Option<PrimaryError>,
    rendered_lines: Vec<String>,
    rendered_truncated: bool,
    field_clipped: bool,
    saw_control_or_bad_escape: bool,
}

impl CargoJsonTracker {
    fn mark_malformed(&mut self) -> CargoLineResult {
        self.saw_unknown_or_malformed = true;
        self.terminal_build = TerminalBuild::None;
        CargoLineResult::UnknownOrMalformedJson
    }

    /// Validate RAW line bytes (strict UTF-8 + RFC-8259 control-byte rejection) BEFORE
    /// any display normalization so malformed raw JSON can never normalize into valid JSON.
    pub(crate) fn feed_raw_line(&mut self, line_no: usize, raw: &[u8]) -> CargoLineResult {
        let trimmed = trim_ascii_ws(raw);
        if trimmed.is_empty() {
            return CargoLineResult::PlainText;
        }
        if trimmed[0] != b'{' {
            self.saw_plain_text = true;
            self.terminal_build = TerminalBuild::None;
            return CargoLineResult::PlainText;
        }
        let Ok(strict_str) = std::str::from_utf8(trimmed) else {
            return self.mark_malformed();
        };
        let Some(JsonValue::Object(obj)) = parse_json(strict_str) else {
            return self.mark_malformed();
        };
        let has_ctrl = obj
            .iter()
            .any(|(k, v)| has_disallowed_control(k) || v.has_disallowed_control());
        if has_ctrl {
            self.saw_control_or_bad_escape = true;
        }
        let Some(reason) = obj.get("reason").and_then(JsonValue::as_str) else {
            return self.mark_malformed();
        };
        let res = match reason {
            "compiler-artifact" | "build-script-executed" => {
                self.saw_cargo_json = true;
                self.terminal_build = TerminalBuild::None;
                CargoLineResult::BenignJson
            }
            "build-finished" => self.handle_build_finished(&obj),
            "compiler-message" => self.handle_compiler_message(line_no, &obj),
            _ => self.mark_malformed(),
        };
        if has_ctrl && matches!(res, CargoLineResult::BenignJson) {
            self.mark_malformed()
        } else {
            res
        }
    }

    fn handle_build_finished(&mut self, obj: &HashMap<String, JsonValue>) -> CargoLineResult {
        self.saw_cargo_json = true;
        self.build_finished_count += 1;
        match obj.get("success").and_then(JsonValue::as_bool) {
            Some(true) => {
                self.terminal_build = if self.ever_failed_build {
                    TerminalBuild::None
                } else {
                    TerminalBuild::Succeeded
                };
                CargoLineResult::BenignJson
            }
            Some(false) => {
                self.ever_failed_build = true;
                self.terminal_build = TerminalBuild::Failed;
                CargoLineResult::FailureJson {
                    rendered_lines: vec!["cargo build-finished: success=false".to_owned()],
                    anchor_text: "cargo build-finished: success=false".to_owned(),
                    priority: 2,
                }
            }
            None => self.mark_malformed(),
        }
    }

    fn handle_compiler_message(
        &mut self,
        line_no: usize,
        obj: &HashMap<String, JsonValue>,
    ) -> CargoLineResult {
        self.saw_cargo_json = true;
        self.terminal_build = TerminalBuild::None;
        let Some(msg) = obj.get("message").and_then(JsonValue::as_object) else {
            self.saw_unknown_or_malformed = true;
            return CargoLineResult::UnknownOrMalformedJson;
        };
        let level = msg.get("level").and_then(JsonValue::as_str).unwrap_or("");
        match level {
            "warning" | "note" | "help" => CargoLineResult::BenignJson,
            "failure-note" => {
                self.saw_failure_note = true;
                let (lines, truncated, bad_input) = collect_rendered(msg);
                self.rendered_truncated |= truncated;
                self.saw_control_or_bad_escape |= bad_input;
                self.push_rendered(&lines);
                let raw = msg
                    .get("message")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("failure-note");
                let (anchor_text, anchor_clipped) = cap_anchor(format!("failure-note: {raw}"));
                self.field_clipped |= anchor_clipped;
                CargoLineResult::FailureJson {
                    rendered_lines: lines,
                    anchor_text,
                    priority: 2,
                }
            }
            l if l == "error" || l == "ice" || l.starts_with("error:") => {
                self.error_count += 1;
                if l == "ice" {
                    self.saw_ice = true;
                }
                let extracted = extract_compiler_message(msg, l);
                self.rendered_truncated |= extracted.rendered_truncated;
                self.field_clipped |= extracted.field_clipped;
                self.saw_control_or_bad_escape |= extracted.bad_input;
                let (hints, lines, raw_msg, summary_text) = (
                    extracted.hints,
                    extracted.lines,
                    extracted.raw_msg,
                    extracted.summary_text,
                );
                let is_summary_only = hints.primary_file.is_none()
                    && hints.error_code.is_none()
                    && (raw_msg.starts_with("aborting due to")
                        || raw_msg.starts_with("could not compile"));
                if !is_summary_only {
                    self.specific_error_count += 1;
                    if self.primary_error.is_none() {
                        let has_usable = (hints.error_code.is_some()
                            || hints.primary_file.is_some())
                            && !lines.is_empty()
                            && (!raw_msg.trim().is_empty() || hints.primary_file.is_some());
                        self.primary_error = Some(PrimaryError {
                            failure: hints,
                            line_no,
                            anchor_text: summary_text.clone(),
                            rendered_lines: lines.clone(),
                            has_usable_content: has_usable,
                        });
                    }
                } else {
                    self.push_rendered(&lines);
                }
                CargoLineResult::FailureJson {
                    rendered_lines: lines,
                    anchor_text: summary_text,
                    priority: if is_summary_only { 2 } else { 3 },
                }
            }
            _ => {
                self.saw_unknown_or_malformed = true;
                CargoLineResult::UnknownOrMalformedJson
            }
        }
    }

    fn push_rendered(&mut self, lines: &[String]) {
        for line in lines {
            if self.rendered_lines.len() >= MAX_RENDERED_LINES {
                self.rendered_truncated = true;
                break;
            }
            self.rendered_lines.push(line.clone());
        }
    }

    pub(crate) fn finalize(
        self,
        input_truncated: bool,
        malformed_escape: bool,
        stripped_control: bool,
        cr_segments_clipped: bool,
    ) -> CargoFinal {
        if !self.saw_cargo_json {
            return CargoFinal::NotCargo;
        }
        let bad_bytes = malformed_escape || stripped_control || self.saw_control_or_bad_escape;
        let clean_eligible = self.terminal_build == TerminalBuild::Succeeded
            && self.build_finished_count == 1
            && !self.ever_failed_build
            && self.error_count == 0
            && !self.saw_failure_note
            && !self.saw_unknown_or_malformed
            && !self.saw_plain_text
            && !self.rendered_truncated
            && !self.field_clipped
            && !cr_segments_clipped
            && !input_truncated
            && !bad_bytes;
        if clean_eligible {
            return CargoFinal::ResolvedClean;
        }
        if let Some(primary) = self.primary_error {
            let short_circuit = self.terminal_build == TerminalBuild::Failed
                && self.build_finished_count == 1
                && self.specific_error_count == 1
                && primary.has_usable_content
                && !self.saw_ice
                && !self.saw_failure_note
                && !self.saw_unknown_or_malformed
                && !self.saw_plain_text
                && !self.rendered_truncated
                && !self.field_clipped
                && !cr_segments_clipped
                && !input_truncated
                && !bad_bytes;
            let mut merge_truncated = false;
            if short_circuit {
                // Place the selected specific error's rendered lines FIRST so primary
                // priority always goes to the specific diagnostic rather than summary-only lines.
                let mut ordered = primary.rendered_lines;
                for line in self.rendered_lines {
                    if ordered.contains(&line) {
                        continue;
                    }
                    if ordered.len() >= MAX_RENDERED_LINES {
                        merge_truncated = true;
                        break;
                    }
                    ordered.push(line);
                }
                if !merge_truncated {
                    return CargoFinal::ResolvedError {
                        failure: primary.failure,
                        rendered_lines: ordered,
                        anchor_line: primary.line_no,
                        anchor_text: primary.anchor_text,
                    };
                }
            }
            return CargoFinal::Unresolved {
                has_failure: true,
                fallback_failure: primary.failure,
                rendered_truncated: self.rendered_truncated || merge_truncated,
                field_clipped: self.field_clipped,
            };
        }
        let has_failure = self.ever_failed_build || self.error_count > 0 || self.saw_failure_note;
        CargoFinal::Unresolved {
            has_failure,
            fallback_failure: FailureHints::default(),
            rendered_truncated: self.rendered_truncated,
            field_clipped: self.field_clipped,
        }
    }
}

fn trim_ascii_ws(mut raw: &[u8]) -> &[u8] {
    raw = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(raw);
    while raw
        .first()
        .is_some_and(|b| matches!(b, b' ' | b'\t' | b'\r'))
    {
        raw = &raw[1..];
    }
    while raw
        .last()
        .is_some_and(|b| matches!(b, b' ' | b'\t' | b'\r'))
    {
        raw = &raw[..raw.len() - 1];
    }
    raw
}

fn collect_rendered(msg: &HashMap<String, JsonValue>) -> (Vec<String>, bool, bool) {
    let mut out = Vec::new();
    let mut truncated = false;
    let mut bad_input = false;
    if let Some(rendered) = msg.get("rendered").and_then(JsonValue::as_str) {
        push_cleaned_rendered(rendered, &mut out, &mut truncated, &mut bad_input);
    }
    if out.is_empty()
        && let Some(raw) = msg.get("message").and_then(JsonValue::as_str)
    {
        push_cleaned_rendered(raw, &mut out, &mut truncated, &mut bad_input);
    }
    (out, truncated, bad_input)
}

fn push_cleaned_rendered(
    text: &str,
    out: &mut Vec<String>,
    truncated: &mut bool,
    bad_input: &mut bool,
) {
    let mut lines = text.lines();
    for rline in lines.by_ref().take(MAX_RENDERED_LINES) {
        for part in rline.split('\r') {
            if part.is_empty() {
                continue;
            }
            let cleaned = clean_single_segment(part);
            *bad_input |= cleaned.malformed_escape || cleaned.stripped_control;
            if cleaned.text.trim().is_empty() {
                continue;
            }
            if out.len() >= MAX_RENDERED_LINES {
                *truncated = true;
                return;
            }
            out.push(cleaned.text);
        }
    }
    if lines.next().is_some() {
        *truncated = true;
    }
}

struct ExtractedCompilerMessage {
    hints: FailureHints,
    lines: Vec<String>,
    raw_msg: String,
    summary_text: String,
    rendered_truncated: bool,
    field_clipped: bool,
    bad_input: bool,
}

fn extract_compiler_message(
    msg: &HashMap<String, JsonValue>,
    level: &str,
) -> ExtractedCompilerMessage {
    let mut field_clipped = false;
    let mut error_code = msg
        .get("code")
        .and_then(JsonValue::as_object)
        .and_then(|c| c.get("code"))
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty())
        .map(|s| {
            let (val, clipped) = cap_field(s.to_owned());
            field_clipped |= clipped;
            val
        });
    if error_code.is_none() && level == "ice" {
        error_code = Some("ICE".to_owned());
    }
    let spans = msg.get("spans").and_then(JsonValue::as_array);
    let primary_span = spans.and_then(|arr| {
        arr.iter()
            .filter_map(JsonValue::as_object)
            .find(|s| s.get("is_primary").and_then(JsonValue::as_bool) == Some(true))
            .or_else(|| arr.iter().filter_map(JsonValue::as_object).next())
    });
    let primary_file = primary_span
        .and_then(|s| s.get("file_name"))
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty())
        .map(|s| {
            let (val, clipped) = cap_field(s.replace('\\', "/"));
            field_clipped |= clipped;
            val
        });
    let line_number = primary_span
        .and_then(|s| s.get("line_start"))
        .and_then(JsonValue::as_u64)
        .filter(|&n| n > 0);
    let raw_msg = msg
        .get("message")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_owned();
    let display_msg = if raw_msg.is_empty() {
        "compiler error"
    } else {
        raw_msg.as_str()
    };
    let (summary_text, anchor_clipped) = cap_anchor(match &error_code {
        Some(code) => format!("error[{code}]: {display_msg}"),
        None => format!("error: {display_msg}"),
    });
    field_clipped |= anchor_clipped;
    let (lines, rendered_truncated, bad_input) = collect_rendered(msg);
    ExtractedCompilerMessage {
        hints: FailureHints {
            error_code,
            primary_file,
            line_number,
            failing_test: None,
        },
        lines,
        raw_msg,
        summary_text,
        rendered_truncated,
        field_clipped,
        bad_input,
    }
}

fn cap_anchor(text: String) -> (String, bool) {
    let (s, clipped) = truncate_utf8(&text, MAX_ANCHOR_TEXT_BYTES);
    (s.to_owned(), clipped)
}
