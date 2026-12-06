//! Streaming `cargo --message-format=json` tracker with strict completion and error rules.

use super::{
    FailureHints,
    detect::clean_line,
    envelope::truncate_utf8,
    hints::{cap_field, extract_annotated_test_from_snippet},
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
    },
}

#[derive(Default)]
pub(crate) struct CargoJsonTracker {
    saw_cargo_json: bool,
    saw_build_finished_ok: bool,
    saw_build_finished_failed: bool,
    saw_failure_note: bool,
    saw_ice: bool,
    saw_unknown_or_malformed: bool,
    saw_plain_text: bool,
    error_count: usize,
    specific_error_count: usize,
    primary_error: Option<(FailureHints, usize, String)>,
    rendered_lines: Vec<String>,
}

impl CargoJsonTracker {
    pub(crate) fn feed_line(&mut self, line_no: usize, line: &str) -> CargoLineResult {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return CargoLineResult::PlainText;
        }
        if !trimmed.starts_with('{') {
            self.saw_plain_text = true;
            return CargoLineResult::PlainText;
        }
        let Some(JsonValue::Object(obj)) = parse_json(trimmed) else {
            self.saw_unknown_or_malformed = true;
            return CargoLineResult::UnknownOrMalformedJson;
        };
        let Some(reason) = obj.get("reason").and_then(JsonValue::as_str) else {
            self.saw_unknown_or_malformed = true;
            return CargoLineResult::UnknownOrMalformedJson;
        };
        match reason {
            "compiler-artifact" | "build-script-executed" => {
                self.saw_cargo_json = true;
                CargoLineResult::BenignJson
            }
            "build-finished" => self.handle_build_finished(&obj),
            "compiler-message" => self.handle_compiler_message(line_no, &obj),
            _ => {
                self.saw_unknown_or_malformed = true;
                CargoLineResult::UnknownOrMalformedJson
            }
        }
    }

    fn handle_build_finished(&mut self, obj: &HashMap<String, JsonValue>) -> CargoLineResult {
        self.saw_cargo_json = true;
        match obj.get("success").and_then(JsonValue::as_bool) {
            Some(true) => {
                if !self.saw_build_finished_failed {
                    self.saw_build_finished_ok = true;
                }
                CargoLineResult::BenignJson
            }
            Some(false) => {
                self.saw_build_finished_failed = true;
                self.saw_build_finished_ok = false;
                CargoLineResult::FailureJson {
                    rendered_lines: vec!["cargo build-finished: success=false".to_owned()],
                    anchor_text: "cargo build-finished: success=false".to_owned(),
                }
            }
            None => {
                self.saw_unknown_or_malformed = true;
                CargoLineResult::UnknownOrMalformedJson
            }
        }
    }

    fn handle_compiler_message(
        &mut self,
        line_no: usize,
        obj: &HashMap<String, JsonValue>,
    ) -> CargoLineResult {
        self.saw_cargo_json = true;
        let Some(msg) = obj.get("message").and_then(JsonValue::as_object) else {
            self.saw_unknown_or_malformed = true;
            return CargoLineResult::UnknownOrMalformedJson;
        };
        let level = msg.get("level").and_then(JsonValue::as_str).unwrap_or("");
        match level {
            "warning" | "note" | "help" => CargoLineResult::BenignJson,
            "failure-note" => {
                self.saw_failure_note = true;
                let lines = collect_rendered(msg);
                self.push_rendered(&lines);
                let raw = msg
                    .get("message")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("failure-note");
                CargoLineResult::FailureJson {
                    rendered_lines: lines,
                    anchor_text: cap_anchor(format!("failure-note: {raw}")),
                }
            }
            l if l == "error" || l == "ice" || l.starts_with("error:") => {
                self.error_count += 1;
                if l == "ice" {
                    self.saw_ice = true;
                }
                let (hints, lines, raw_msg, summary_text) = extract_compiler_message(msg, l);
                let is_summary_only = hints.primary_file.is_none()
                    && hints.error_code.is_none()
                    && (raw_msg.starts_with("aborting due to")
                        || raw_msg.starts_with("could not compile"));
                self.push_rendered(&lines);
                if !is_summary_only {
                    self.specific_error_count += 1;
                    if self.primary_error.is_none() {
                        self.primary_error = Some((hints, line_no, summary_text.clone()));
                    }
                }
                CargoLineResult::FailureJson {
                    rendered_lines: lines,
                    anchor_text: summary_text,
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
                break;
            }
            self.rendered_lines.push(line.clone());
        }
    }

    pub(crate) fn finalize(self, input_truncated: bool, malformed_escape: bool) -> CargoFinal {
        if !self.saw_cargo_json {
            return CargoFinal::NotCargo;
        }
        let clean_eligible = self.saw_build_finished_ok
            && !self.saw_build_finished_failed
            && self.error_count == 0
            && !self.saw_failure_note
            && !self.saw_unknown_or_malformed
            && !self.saw_plain_text
            && !input_truncated
            && !malformed_escape;
        if clean_eligible {
            return CargoFinal::ResolvedClean;
        }
        if let Some((failure, anchor_line, anchor_text)) = self.primary_error {
            let has_concrete = failure.error_code.is_some() || failure.primary_file.is_some();
            let short_circuit = self.saw_build_finished_failed
                && self.specific_error_count == 1
                && has_concrete
                && !self.saw_ice
                && !self.saw_failure_note
                && !self.saw_unknown_or_malformed
                && !self.saw_plain_text
                && !input_truncated
                && !malformed_escape;
            if short_circuit {
                return CargoFinal::ResolvedError {
                    failure,
                    rendered_lines: self.rendered_lines,
                    anchor_line,
                    anchor_text,
                };
            }
            return CargoFinal::Unresolved {
                has_failure: true,
                fallback_failure: failure,
            };
        }
        let has_failure =
            self.saw_build_finished_failed || self.error_count > 0 || self.saw_failure_note;
        CargoFinal::Unresolved {
            has_failure,
            fallback_failure: FailureHints::default(),
        }
    }
}

fn collect_rendered(msg: &HashMap<String, JsonValue>) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(rendered) = msg.get("rendered").and_then(JsonValue::as_str) {
        for rline in rendered.lines().take(MAX_RENDERED_LINES) {
            out.push(clean_line(rline).text);
        }
    }
    if out.is_empty()
        && let Some(raw) = msg.get("message").and_then(JsonValue::as_str)
    {
        out.push(clean_line(raw).text);
    }
    out
}

fn extract_compiler_message(
    msg: &HashMap<String, JsonValue>,
    level: &str,
) -> (FailureHints, Vec<String>, String, String) {
    let mut error_code = msg
        .get("code")
        .and_then(JsonValue::as_object)
        .and_then(|c| c.get("code"))
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty())
        .map(|s| cap_field(s.to_owned()));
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
        .map(|s| cap_field(s.replace('\\', "/")));
    let line_number = primary_span
        .and_then(|s| s.get("line_start"))
        .and_then(JsonValue::as_u64);
    let rendered_str = msg
        .get("rendered")
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    let failing_test = extract_annotated_test_from_snippet(rendered_str);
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
    let summary_text = cap_anchor(match &error_code {
        Some(code) => format!("error[{code}]: {display_msg}"),
        None => format!("error: {display_msg}"),
    });
    let lines = collect_rendered(msg);
    (
        FailureHints {
            error_code,
            primary_file,
            line_number,
            failing_test,
        },
        lines,
        raw_msg,
        summary_text,
    )
}

fn cap_anchor(text: String) -> String {
    let (s, _) = truncate_utf8(&text, MAX_ANCHOR_TEXT_BYTES);
    s.to_owned()
}
