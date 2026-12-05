//! Finrod: bounded project inspection and explicit local Cargo checks.

mod capture;
mod check;
mod cli;
mod http;
mod pdf;
mod read;

use capture::{Capture, End, Limits};
use clap::Parser;
use cli::{Action, Cli};
use std::{
    io::{self, Write},
    process::{ExitCode, ExitStatus, Stdio},
    time::{Duration, Instant},
};

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(code) => code,
        Err(error) => {
            diagnostic(format_args!("finrod: {error}"));
            ExitCode::from(if error.kind() == io::ErrorKind::TimedOut {
                124
            } else {
                2
            })
        }
    }
}

/// Best-effort diagnostic write to stderr; failures (e.g. closed stderr) are ignored.
fn diagnostic(args: std::fmt::Arguments<'_>) {
    let _ = writeln!(io::stderr().lock(), "{args}");
}

fn run(cli: Cli) -> io::Result<ExitCode> {
    let limits = Limits {
        bytes: usize::try_from(cli.max_bytes).map_err(io::Error::other)?,
        lines: usize::try_from(cli.max_lines).map_err(io::Error::other)?,
    };
    let checking = matches!(cli.action, Action::RunCheck { .. });
    let timeout_ms = cli
        .timeout_ms
        .unwrap_or(if checking { 120_000 } else { 10_000 });
    let timeout = Duration::from_millis(timeout_ms);
    if let Action::Read(args) = &cli.action {
        emit(
            "stdout",
            read::run(args, limits, timeout)?,
            io::stdout().lock(),
        )?;
        return Ok(ExitCode::SUCCESS);
    }
    let request = match &cli.action {
        Action::HttpProbe(args) => match http::Request::prepare(args, timeout) {
            Ok(request) => Some(request),
            // Only a missing getent can surface as NotFound here.
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                diagnostic(format_args!("finrod: backend getent is not on PATH"));
                return Ok(ExitCode::from(127));
            }
            Err(error) => return Err(error),
        },
        _ => None,
    };
    let (mut cmd, timeout) = match &request {
        Some(request) => request.command(limits)?,
        None => (cli.action.backend()?, timeout),
    };
    cmd.env("NO_COLOR", "1");
    if !matches!(cli.action, Action::PdfInfo { .. } | Action::PdfText(_)) {
        cmd.stdin(if cli.action.inherits_stdin() {
            Stdio::inherit()
        } else {
            Stdio::null()
        });
    }
    let started = Instant::now();
    let result = if checking {
        check::run(&mut cmd, limits, timeout)
    } else {
        capture::run(&mut cmd, limits, timeout)
    };
    let mut output = match result {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            diagnostic(format_args!(
                "finrod: backend {} is not on PATH",
                cmd.get_program().to_string_lossy()
            ));
            return Ok(ExitCode::from(127));
        }
        result => result?,
    };
    if let Action::PdfText(args) = &cli.action {
        output.stdout = args.label(output.stdout, limits);
    }
    emit("stdout", output.stdout, io::stdout().lock())?;
    emit("stderr", output.stderr, io::stderr().lock())?;
    if let Some(request) = request {
        let status = request.status()?;
        if status.is_none() && matches!(output.end, End::Exited(result) if result.success()) {
            return Err(io::Error::other(
                "curl did not report an HTTP status; curl 8.4 or newer is required",
            ));
        }
        let status = status.map_or_else(|| "none".to_owned(), |code| code.to_string());
        diagnostic(format_args!("finrod: http_status={status}"));
    }
    match output.end {
        End::Exited(status) => {
            if checking {
                let outcome = status
                    .code()
                    .map_or_else(|| status.to_string(), |code| format!("exit {code}"));
                diagnostic(format_args!(
                    "finrod: Cargo check finished: {outcome} in {} ms",
                    started.elapsed().as_millis()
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
            diagnostic(format_args!(
                "finrod: {} cancelled in {} ms",
                cmd.get_program().to_string_lossy(),
                started.elapsed().as_millis()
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

fn emit(name: &str, capture: Capture, mut stream: impl Write) -> io::Result<()> {
    match stream
        .write_all(&capture.data)
        .and_then(|()| stream.flush())
    {
        Err(error) if error.kind() != io::ErrorKind::BrokenPipe => return Err(error),
        _ => {}
    }
    drop(stream);
    if capture.truncated {
        diagnostic(format_args!(
            "finrod: {name} truncated; kept {} bytes",
            capture.data.len()
        ));
    }
    Ok(())
}
