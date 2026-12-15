mod cli;

use std::io::{self, Write};
use std::process::ExitCode;

use dig_rs::args::{self, Action};
use dig_rs::dig::{EXIT_INTERNAL, EXIT_USAGE, Runner};

const BIN: &str = "dig-rs";

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let rc = if argv.iter().any(|a| a == "-r") {
        None
    } else {
        std::env::var_os("HOME")
            .and_then(|h| std::fs::read_to_string(std::path::Path::new(&h).join(".digrc")).ok())
    };
    let code = match args::parse_with_rc(&argv, rc.as_deref()) {
        Err(e) => {
            eprint!("{e}\n{}", cli::USAGE);
            EXIT_USAGE
        }
        Ok(Action::Help) => emit(cli::USAGE.as_bytes()),
        Ok(Action::Version) => {
            eprintln!("{BIN} {}", env!("CARGO_PKG_VERSION"));
            0
        }
        Ok(Action::Man) => match man_page() {
            Ok(p) => emit(&p),
            Err(_) => EXIT_INTERNAL,
        },
        Ok(Action::Completions(shell)) => match shell.parse::<clap_complete::Shell>() {
            Ok(sh) => {
                let mut script = Vec::new();
                clap_complete::generate(sh, &mut cli::command(), BIN, &mut script);
                emit(&script)
            }
            Err(_) => {
                eprintln!("{BIN}: unknown shell '{shell}' (bash, elvish, fish, powershell, zsh)");
                EXIT_USAGE
            }
        },
        Ok(Action::Run(mut config)) => {
            let resolv = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
            let servers = args::resolv_conf_servers(&resolv);
            let stdout = io::stdout();
            let mut out = io::BufWriter::new(stdout.lock());
            let mut err = io::stderr();
            let mut runner = Runner::new(&mut out, &mut err, argv.join(" "), servers);
            let code = match runner.run(&mut config) {
                Ok(c) => c,
                Err(e) if e.kind() == io::ErrorKind::BrokenPipe => 0,
                Err(e) => {
                    eprintln!("{BIN}: {e}");
                    EXIT_INTERNAL
                }
            };
            drop(runner);
            match out.flush() {
                Err(e) if e.kind() != io::ErrorKind::BrokenPipe => EXIT_INTERNAL,
                _ => code,
            }
        }
    };
    ExitCode::from(code as u8)
}

/// Writes bytes to stdout, ignoring a closed pipe.
fn emit(bytes: &[u8]) -> i32 {
    let mut out = io::stdout().lock();
    match out.write_all(bytes).and_then(|_| out.flush()) {
        Err(e) if e.kind() != io::ErrorKind::BrokenPipe => EXIT_INTERNAL,
        _ => 0,
    }
}

fn roff(text: &str) -> String {
    // Escape backslashes, dashes (so options copy as typed), and dots that
    // would start a request.
    text.replace('\\', "\\e")
        .replace('-', "\\-")
        .replace("\n.", "\n\\&.")
}

fn man_page() -> io::Result<Vec<u8>> {
    let man = clap_mangen::Man::new(cli::command());
    let mut page = Vec::new();
    man.render_title(&mut page)?;
    man.render_name_section(&mut page)?;
    man.render_synopsis_section(&mut page)?;
    man.render_description_section(&mut page)?;
    man.render_options_section(&mut page)?;
    page.extend_from_slice(b".SH QUERY OPTIONS\n.nf\n");
    let plus = cli::USAGE
        .split_once("d-opt    is of the form")
        .map(|(_, r)| r)
        .unwrap_or("");
    let plus = plus
        .split_once("global d-opts")
        .map(|(l, _)| l)
        .unwrap_or(plus);
    for line in plus.lines().skip(1) {
        page.extend_from_slice(format!("{}\n", roff(line.trim_start())).as_bytes());
    }
    page.extend_from_slice(b".fi\n");
    page.extend_from_slice(format!(".SH EXIT STATUS\n{}\n", roff(cli::EXIT_STATUS)).as_bytes());
    page.extend_from_slice(b".SH COMPATIBILITY\n");
    for para in cli::COMPATIBILITY.split("\n\n") {
        page.extend_from_slice(format!(".PP\n{}\n", roff(para)).as_bytes());
    }
    man.render_version_section(&mut page)?;
    Ok(page)
}
