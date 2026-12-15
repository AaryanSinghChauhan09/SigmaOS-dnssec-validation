#![forbid(unsafe_code)]
//! SigmaOS-dnssec-validation — DNSSEC validation CLI.
//!
//! Commands:
//!   check NAME [TYPE] [@SERVER]   dig +dnssec query, report validation
//!   delv NAME [@SERVER]           Full chain validation (delv)
//!   batch FILE                    Check each NAME in file (one per line)
//!
//! Env: SIGMAOS_DIG, SIGMAOS_DELV.

use std::process::ExitCode;

use dnssec_validation::Dnssec;

fn fail(msg: impl std::fmt::Display) -> ExitCode {
    eprintln!("sigmaos-dnssec-validation: {msg}");
    ExitCode::FAILURE
}

const USAGE: &str = "usage: sigmaos-dnssec-validation <command>\n\
         \n\
         commands:\n\
         \x20 check NAME [TYPE] [@SERVER]\n\
         \x20 delv NAME [@SERVER]\n\
         \x20 batch FILE";

fn usage() -> ! {
    eprintln!("{USAGE}");
    std::process::exit(2);
}

fn help() -> ! {
    println!("{USAGE}");
    std::process::exit(0);
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        help();
    }
    let d = Dnssec::new();
    match args[0].as_str() {
        "check" => {
            let Some(name) = args.get(1) else { usage() };
            // args[2] = type, args[3] = @server (either order tolerated
            // loosely: @-prefixed arg is always the server).
            let mut qtype = "A".to_string();
            let mut server = None;
            for a in &args[2..] {
                if let Some(s) = a.strip_prefix('@') {
                    server = Some(s.to_string());
                } else {
                    qtype = a.clone();
                }
            }
            match d.query(name, &qtype, server.as_deref()) {
                Ok(r) => {
                    println!(
                        "{} {} status={} ad={} rrsig={} validated={}",
                        r.name,
                        r.qtype,
                        r.status,
                        r.ad_bit,
                        r.rrsig_count,
                        r.validated()
                    );
                    if r.validated() {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::from(1)
                    }
                }
                Err(e) => fail(e),
            }
        }
        "delv" => {
            let Some(name) = args.get(1) else { usage() };
            let server = args
                .get(2)
                .and_then(|a| a.strip_prefix('@').map(str::to_string));
            match d.delv(name, server.as_deref()) {
                Ok(out) => {
                    print!("{out}");
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e),
            }
        }
        "batch" => {
            let Some(path) = args.get(1) else { usage() };
            let text = match std::fs::read_to_string(path) {
                Ok(t) => t,
                Err(e) => return fail(e),
            };
            let mut failures = 0usize;
            for line in text.lines() {
                let name = line.trim();
                if name.is_empty() || name.starts_with('#') {
                    continue;
                }
                match d.query(name, "A", None) {
                    Ok(r) => println!("{} {} validated={}", r.name, r.status, r.validated()),
                    Err(e) => {
                        println!("{name} ERROR {e}");
                        failures += 1;
                    }
                }
            }
            if failures > 0 {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            }
        }
        _ => usage(),
    }
}
