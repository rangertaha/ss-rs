mod cli;

use std::io::{self, Write};
use std::process::ExitCode;

use ss_rs::args::{self, Action};
use ss_rs::ss::{self, Source};

const BIN: &str = "ss-rs";

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let code = match args::parse(&argv) {
        Err(e) => {
            eprintln!("{BIN}: {}", e.message);
            if e.usage {
                eprint!("{}", cli::USAGE);
            }
            e.code
        }
        Ok(Action::Help) => emit(cli::USAGE.as_bytes()),
        Ok(Action::Version) => emit(format!("{BIN} {}\n", env!("CARGO_PKG_VERSION")).as_bytes()),
        Ok(Action::Man) => match man_page() {
            Ok(p) => emit(&p),
            Err(_) => 1,
        },
        Ok(Action::Completions(shell)) => match shell.parse::<clap_complete::Shell>() {
            Ok(sh) => {
                let mut script = Vec::new();
                clap_complete::generate(sh, &mut cli::command(), BIN, &mut script);
                emit(&script)
            }
            Err(_) => {
                eprintln!("{BIN}: unknown shell '{shell}' (bash, elvish, fish, powershell, zsh)");
                255
            }
        },
        Ok(Action::Run(opts)) => {
            let stdout = io::stdout();
            let mut out = io::BufWriter::new(stdout.lock());
            let mut src = Source::new();
            let code = match ss::run(&opts, &mut src, &mut out) {
                Ok(c) => c,
                Err(e) if e.kind() == io::ErrorKind::BrokenPipe => 0,
                Err(e) => {
                    eprintln!("{BIN}: {e}");
                    1
                }
            };
            match out.flush() {
                Err(e) if e.kind() != io::ErrorKind::BrokenPipe => 1,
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
        Err(e) if e.kind() != io::ErrorKind::BrokenPipe => 1,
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
    page.extend_from_slice(b".SH FILTER\n.nf\n");
    let filter = cli::USAGE
        .split_once("FILTER := ")
        .map(|(_, r)| r)
        .unwrap_or("");
    page.extend_from_slice(format!("FILTER := {}", roff(filter)).as_bytes());
    page.extend_from_slice(format!("\n{}", roff(cli::EXPRESSION)).as_bytes());
    page.extend_from_slice(
        b".fi\n.PP\nExample: ss\\-rs \\-tn state established '( dport = :443 or sport = :443 )'\n",
    );
    page.extend_from_slice(format!(".SH EXIT STATUS\n{}\n", roff(cli::EXIT_STATUS)).as_bytes());
    page.extend_from_slice(b".SH COMPATIBILITY\n");
    for para in cli::COMPATIBILITY.split("\n\n") {
        page.extend_from_slice(format!(".PP\n{}\n", roff(para)).as_bytes());
    }
    man.render_version_section(&mut page)?;
    Ok(page)
}
