//! engram-lens: bounded project inspection and explicit local Cargo checks.

mod capture;
mod check;
mod ci_slice;
mod cli;
mod doctor;
mod egress;
mod http;
mod pack;
mod pdf;
mod read;

use capture::{Capture, End, Limits};
use clap::Parser;
use cli::{Action, Cli};
use std::{
    io::{self, IsTerminal, Write},
    process::{ExitCode, ExitStatus, Stdio},
    time::{Duration, Instant},
};

fn main() -> ExitCode {
    let mut diag = Diagnostics::new();
    match run(Cli::parse(), &mut diag) {
        Ok(code) => code,
        Err(error) => {
            diag.line(format_args!("engram-lens: {error}"));
            ExitCode::from(if error.kind() == io::ErrorKind::TimedOut {
                124
            } else {
                2
            })
        }
    }
}

/// Best-effort stderr writer that frames `engram-lens:` notices on their own line
/// and never lets a closed/broken stderr overwrite the backend exit status.
struct Diagnostics {
    needs_newline: bool,
}

impl Diagnostics {
    fn new() -> Self {
        Self {
            needs_newline: false,
        }
    }

    fn write_stderr(&mut self, capture: &Capture) {
        let mut stderr = io::stderr().lock();
        let _ = stderr
            .write_all(&capture.data)
            .and_then(|()| stderr.flush());
        if capture.data.last().is_some_and(|byte| *byte != b'\n') {
            self.needs_newline = true;
        }
    }

    fn line(&mut self, args: std::fmt::Arguments<'_>) {
        let mut stderr = io::stderr().lock();
        if self.needs_newline {
            let _ = stderr.write_all(b"\n");
            self.needs_newline = false;
        }
        let _ = writeln!(stderr, "{args}");
    }
}

fn run(cli: Cli, diag: &mut Diagnostics) -> io::Result<ExitCode> {
    let slicing = matches!(cli.action, Action::CiSlice(_));
    let max_bytes = cli.max_bytes.map_or(
        if slicing {
            ci_slice::DEFAULT_SLICE_BYTES
        } else {
            12_000
        },
        |v| v as usize,
    );
    let max_lines = cli.max_lines.map_or(
        if slicing {
            ci_slice::DEFAULT_SLICE_LINES
        } else {
            100
        },
        |v| v as usize,
    );
    let limits = Limits {
        bytes: max_bytes,
        lines: max_lines,
    };
    let checking = matches!(cli.action, Action::RunCheck { .. });
    let timeout_ms = cli
        .timeout_ms
        .unwrap_or(if checking { 120_000 } else { 10_000 });
    let timeout = Duration::from_millis(timeout_ms);
    let started = Instant::now();
    let deadline = started + timeout;
    if let Action::Doctor(args) = &cli.action {
        let report = doctor::run(args);
        write_all_stdout(report.as_bytes())?;
        return Ok(ExitCode::SUCCESS);
    }
    if let Action::Read(args) = &cli.action {
        let output = read::run(args, limits, deadline)?;
        emit_stdout(&output, diag)?;
        return Ok(ExitCode::SUCCESS);
    }
    if let Action::CiSlice(args) = &cli.action {
        if args.reads_stdin() && io::stdin().is_terminal() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "interactive terminal stdin is not supported; pipe input or pass a file path",
            ));
        }
        let output = ci_slice::run(args, limits, deadline)?;
        ci_slice::write_stdout_with_deadline(output.into_bytes(), deadline)?;
        return Ok(ExitCode::SUCCESS);
    }
    if let Action::Pack(args) = &cli.action {
        let output = pack::run(args, deadline)?;
        ci_slice::write_stdout_with_deadline(output.into_bytes(), deadline)?;
        return Ok(ExitCode::SUCCESS);
    }
    let inherits_stdin = cli.action.inherits_stdin();
    if inherits_stdin && io::stdin().is_terminal() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "interactive terminal stdin is not supported; pipe input or pass a file path",
        ));
    }
    let request = match &cli.action {
        Action::HttpProbe(args) => match http::Request::prepare(args, deadline) {
            Ok(request) => Some(request),
            Err(http::PrepareError::MissingBackend(backend)) => {
                diag.line(format_args!(
                    "engram-lens: backend {backend} is not on PATH"
                ));
                return Ok(ExitCode::from(127));
            }
            #[cfg(target_os = "linux")]
            Err(http::PrepareError::Cancelled { backend, code }) => {
                diag.line(format_args!(
                    "engram-lens: {backend} cancelled in {} ms",
                    started.elapsed().as_millis()
                ));
                return Ok(ExitCode::from(code));
            }
            Err(http::PrepareError::Io(error)) => return Err(error),
        },
        _ => None,
    };
    let mut cmd = match &request {
        Some(request) => request.command(limits)?,
        None => cli.action.backend()?,
    };
    cmd.env("NO_COLOR", "1");
    if !matches!(cli.action, Action::PdfInfo { .. } | Action::PdfText(_)) {
        cmd.stdin(if inherits_stdin {
            Stdio::inherit()
        } else {
            Stdio::null()
        });
    }
    let run_started = Instant::now();
    let result = if checking {
        check::run(&mut cmd, limits, deadline)
    } else {
        capture::run(&mut cmd, limits, deadline)
    };
    let mut output = match result {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            diag.line(format_args!(
                "engram-lens: backend {} is not on PATH",
                cmd.get_program().to_string_lossy()
            ));
            return Ok(ExitCode::from(127));
        }
        result => result?,
    };
    if let Action::PdfText(args) = &cli.action {
        output.stdout = args.label(output.stdout, limits);
    }
    emit_stdout(&output.stdout, diag)?;
    emit_stderr(&output.stderr, diag);
    if let Some(request) = request {
        let status = request.status()?;
        if status.is_none() && matches!(output.end, End::Exited(result) if result.success()) {
            return Err(io::Error::other(
                "curl did not report an HTTP status; curl 8.4 or newer is required",
            ));
        }
        let status = status.map_or_else(|| "none".to_owned(), |code| code.to_string());
        diag.line(format_args!("engram-lens: http_status={status}"));
    }
    match output.end {
        End::Exited(status) => {
            if checking {
                let outcome = status
                    .code()
                    .map_or_else(|| status.to_string(), |code| format!("exit {code}"));
                diag.line(format_args!(
                    "engram-lens: Cargo check finished: {outcome} in {} ms",
                    run_started.elapsed().as_millis()
                ));
            }
            Ok(exit_code(status))
        }
        End::TimedOut => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!(
                "{} timed out after {timeout_ms} ms",
                cmd.get_program().to_string_lossy()
            ),
        )),
        #[cfg(target_os = "linux")]
        End::Cancelled(code) => {
            diag.line(format_args!(
                "engram-lens: {} cancelled in {} ms",
                cmd.get_program().to_string_lossy(),
                run_started.elapsed().as_millis()
            ));
            Ok(ExitCode::from(code))
        }
    }
}

fn exit_code(status: ExitStatus) -> ExitCode {
    #[cfg(unix)]
    use std::os::unix::process::ExitStatusExt;
    #[cfg(unix)]
    if let Some(signal) = status.signal() {
        return ExitCode::from(u8::try_from(128 + signal).unwrap_or(2));
    }
    ExitCode::from(
        status
            .code()
            .and_then(|code| u8::try_from(code).ok())
            .unwrap_or(2),
    )
}

fn write_all_stdout(data: &[u8]) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    match stdout.write_all(data).and_then(|()| stdout.flush()) {
        Err(error) if error.kind() != io::ErrorKind::BrokenPipe => Err(error),
        _ => Ok(()),
    }
}

fn emit_stdout(capture: &Capture, diag: &mut Diagnostics) -> io::Result<()> {
    write_all_stdout(&capture.data)?;
    if capture.truncated {
        diag.line(format_args!(
            "engram-lens: stdout truncated; kept {} bytes",
            capture.data.len()
        ));
    }
    Ok(())
}

fn emit_stderr(capture: &Capture, diag: &mut Diagnostics) {
    diag.write_stderr(capture);
    if capture.truncated {
        diag.line(format_args!(
            "engram-lens: stderr truncated; kept {} bytes",
            capture.data.len()
        ));
    }
}
