use postscan::{clean, scan::scan, Finding, Sev};
use std::path::PathBuf;
use std::process::exit;

// std's print macros panic when the reader is gone (`| head`); losing the rest of the text is fine, crashing is not.
macro_rules! println { ($($t:tt)*) => {{ let _ = std::io::Write::write_fmt(&mut std::io::stdout(), format_args!("{}\n", format_args!($($t)*))); }} }
macro_rules! eprintln { ($($t:tt)*) => {{ let _ = std::io::Write::write_fmt(&mut std::io::stderr(), format_args!("{}\n", format_args!($($t)*))); }} }

const USAGE: &str = "usage: postscan scan [PROJECT_DIR|node_modules] [--json]
read-only

Exit code  When
0          clean: every package found was checked, no HIGH finding
1          HIGH: at least one HIGH finding, and everything was checked
2          incomplete: something was not checked (not-checked or unparsed finding), with or without HIGH findings
2          nothing scanned: no packages, no node_modules, dependencies not installed, or Yarn PnP without node_modules
2          usage error: unknown command or option, or a path that is missing or is a file";

fn esc(s: &str) -> String {
    let mut o = String::new();
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o
}

fn print_json(fs: &[Finding], pk: usize, inst: usize, large: usize) {
    let items: Vec<String> = fs
        .iter()
        .map(|f| {
            format!(
                "    {{\"severity\":\"{}\",\"package\":\"{}\",\"file\":\"{}\",\"line\":{},\"rule\":\"{}\",\"message\":\"{}\",\"fix\":\"{}\"}}",
                f.sev.name(), esc(&f.pkg), esc(&f.file), f.line, f.rule, esc(&f.msg), esc(&f.fix)
            )
        })
        .collect();
    println!("{{\n  \"packages_scanned\": {pk},\n  \"packages_with_install_scripts\": {inst},\n  \"files_skipped_too_large\": {large},\n  \"findings\": [\n{}\n  ]\n}}", items.join(",\n"));
}

fn print_table(fs: &[Finding], pk: usize, inst: usize, large: usize) {
    for f in fs {
        println!("{:<6} {}:{}  [{}]  {}", f.sev.name(), f.file, f.line, f.rule, f.msg);
        println!("       package {}  fix: {}", f.pkg, f.fix);
    }
    let c = |s| fs.iter().filter(|f| f.sev == s).count();
    println!("{} packages scanned, {} with install scripts, {} file(s) skipped (too large)", pk, inst, large);
    println!("{} high, {} medium, {} low", c(Sev::High), c(Sev::Medium), c(Sev::Low));
}

fn main() {
    // args_os: a path that is not valid UTF-8 must not panic
    let os: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    let args: Vec<String> = os.iter().map(|a| a.to_string_lossy().into_owned()).collect();
    if args.iter().any(|a| a == "--help" || a == "-h") || args.first().is_some_and(|a| a == "help") {
        println!("{USAGE}");
        return;
    }
    let json = args.iter().any(|a| a == "--json");
    let rest: Vec<&String> = args.iter().filter(|a| *a != "--json").collect();
    // a second folder or a mistyped option must not be dropped: the result would look clean for something never scanned
    if let Some(x) = rest.iter().skip(1).find(|a| a.starts_with('-')).or(rest.get(2)) {
        let what = if x.starts_with('-') { "unknown option" } else { "unexpected argument" };
        eprintln!("postscan: {what} {} (usage: postscan scan [FOLDER] [--json], one folder per run)", clean(x));
        exit(2);
    }
    match rest.first().map(|s| s.as_str()) {
        Some("scan") => {
            // the original bytes of the path argument
            let path = os.iter().filter(|a| *a != "--json").nth(1).map_or_else(|| PathBuf::from("."), PathBuf::from);
            match scan(&path) {
                Ok(r) => {
                    if json { print_json(&r.findings, r.packages, r.with_install_scripts, r.skipped_large) } else { print_table(&r.findings, r.packages, r.with_install_scripts, r.skipped_large) }
                    // 1 would read as "these are all the problems", so an incomplete scan is 2 even with HIGH findings
                    if r.incomplete() {
                        eprintln!("postscan: INCOMPLETE scan ({} packages scanned): not a clean result, see the not-checked findings; exit 2", r.packages);
                        exit(2);
                    }
                    exit(if r.findings.iter().any(|f| f.sev == Sev::High) { 1 } else { 0 });
                }
                Err(e) => {
                    eprintln!("postscan: {e}"); // scan() has already made paths safe to print
                    exit(2);
                }
            }
        }
        Some("--version" | "-V" | "version") => println!("postscan {}", env!("CARGO_PKG_VERSION")),
        other => {
            if let Some(x) = other {
                eprintln!("postscan: unknown command {0}: did you mean `postscan scan {0}`?", clean(x));
            }
            eprintln!("{USAGE}");
            exit(2);
        }
    }
}
