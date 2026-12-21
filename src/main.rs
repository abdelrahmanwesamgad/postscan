use postscan::{clean, scan::scan, Finding, Sev};
use std::path::PathBuf;
use std::process::exit;

// std's print macros panic when the reader is gone (`| head`); losing the rest of the text is fine, crashing is not.
macro_rules! println { ($($t:tt)*) => {{ let _ = std::io::Write::write_fmt(&mut std::io::stdout(), format_args!("{}\n", format_args!($($t)*))); }} }
macro_rules! eprintln { ($($t:tt)*) => {{ let _ = std::io::Write::write_fmt(&mut std::io::stderr(), format_args!("{}\n", format_args!($($t)*))); }} }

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
    let args: Vec<String> = std::env::args().skip(1).collect();
    let json = args.iter().any(|a| a == "--json");
    let rest: Vec<&String> = args.iter().filter(|a| *a != "--json").collect();
    // a second folder or a mistyped option must not be dropped: the result would look clean for something never scanned
    if let Some(x) = rest.iter().skip(1).find(|a| a.starts_with('-')).or(rest.get(2)) {
        eprintln!("postscan: unexpected argument {} (one path per run)", clean(x));
        exit(2);
    }
    match rest.first().map(|s| s.as_str()) {
        Some("scan") => {
            let path = PathBuf::from(rest.get(1).map(|s| s.as_str()).unwrap_or("."));
            match scan(&path) {
                Ok(r) => {
                    if json { print_json(&r.findings, r.packages, r.with_install_scripts, r.skipped_large) } else { print_table(&r.findings, r.packages, r.with_install_scripts, r.skipped_large) }
                    exit(if r.findings.iter().any(|f| f.sev == Sev::High) { 1 } else { 0 });
                }
                Err(e) => {
                    eprintln!("postscan: {}", clean(&e));
                    exit(2);
                }
            }
        }
        Some("--version") => println!("postscan {}", env!("CARGO_PKG_VERSION")),
        _ => {
            eprintln!("usage: postscan scan [PROJECT_DIR|node_modules] [--json]\nread-only; exit 1 if any HIGH finding, 2 on usage error");
            exit(2);
        }
    }
}
