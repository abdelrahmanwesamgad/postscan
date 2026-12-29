//! node_modules discovery and orchestration. Reads files; never executes, resolves symlinks, or connects.
use crate::json::{self, N};
use crate::rules::{self, Hit};
use crate::{clean, Finding, Sev};
use std::fs;
use std::path::{Component, Path, PathBuf};

const MAX_JSON: u64 = 2 * 1024 * 1024;
const MAX_TEXT: u64 = 256 * 1024;
const MAX_SCRIPT: u64 = 5 * 1024 * 1024;
const MAX_DEPTH: usize = 24;
const MAX_PACKAGES: usize = 200_000;
/// In a package whose install command loads more than `BIG` files, a match more than `NEAR` loads away is more likely
/// a library function nobody calls on install (nx, openclaw) than an attack. A short chain of small files stays HIGH.
const NEAR: usize = 2;
const BIG: usize = 50;
/// Files followed per package, so a hostile one cannot keep the scan busy.
const MAX_FOLLOWED: usize = 5000;
const LIFECYCLE: &[&str] = &["preinstall", "install", "postinstall"];
const INSTR_ROOT: &[&str] = &["AGENTS.md", "CLAUDE.md", "GEMINI.md", "SKILL.md", ".cursorrules", ".windsurfrules"];

#[derive(Default)]
pub struct Report {
    pub findings: Vec<Finding>,
    pub packages: usize,
    pub with_install_scripts: usize,
    pub skipped_large: usize,
    /// Package links that lead out of the project, so they were not scanned.
    outside: Vec<PathBuf>,
    truncated: bool,
    /// Project folders reached through a link, so each is scanned once.
    linked: std::collections::HashSet<PathBuf>,
}

fn dirs_sorted(d: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = fs::read_dir(d).map(|r| r.flatten().map(|e| e.path()).collect()).unwrap_or_default();
    v.sort();
    v
}
fn real_dir(p: &Path) -> bool {
    fs::symlink_metadata(p).map(|m| m.file_type().is_dir()).unwrap_or(false)
}
fn real_file_len(p: &Path) -> Option<u64> {
    fs::symlink_metadata(p).ok().filter(|m| m.file_type().is_file()).map(|m| m.len())
}
fn read_capped(p: &Path, cap: u64, rep: &mut Report) -> Option<String> {
    let len = real_file_len(p)?;
    if len > cap {
        rep.skipped_large += 1;
        return None;
    }
    fs::read(p).ok().map(|b| decode(&b))
}
/// UTF-8, or UTF-16 with a byte order mark (PowerShell runs those).
fn decode(b: &[u8]) -> String {
    let utf16 = |f: fn([u8; 2]) -> u16| String::from_utf16_lossy(&b[2..].as_chunks::<2>().0.iter().map(|&c| f(c)).collect::<Vec<_>>());
    match b {
        [0xFF, 0xFE, ..] => utf16(u16::from_le_bytes),
        [0xFE, 0xFF, ..] => utf16(u16::from_be_bytes),
        _ => String::from_utf8_lossy(b).into_owned(),
    }
}

fn not_checked_folder(root: &Path, dir: &Path, msg: &str, rep: &mut Report) {
    let ctx = Ctx { root, pkg: clean(&dir.file_name().unwrap_or_default().to_string_lossy()) };
    let h = Hit { sev: Sev::Medium, line: 1, rule: "package-not-checked", msg: msg.into(), fix: "check the folder's permissions, or look at it by hand" };
    ctx.push(rep, dir, vec![h], 0, "");
}
/// Reports a folder that exists but cannot be listed; without this its packages would silently count as clean.
fn unreadable(root: &Path, dir: &Path, rep: &mut Report) -> bool {
    let denied = fs::read_dir(dir).is_err_and(|e| e.kind() != std::io::ErrorKind::NotFound);
    if denied {
        not_checked_folder(root, dir, "this folder cannot be read, so the packages in it were not checked", rep);
    }
    denied
}

/// `read_capped`, saying so when a file that is there was not read.
fn read_checked(ctx: &Ctx, p: &Path, cap: u64, rep: &mut Report) -> Option<String> {
    let text = read_capped(p, cap, rep);
    if text.is_none() && real_file_len(p).is_some() {
        let h = Hit { sev: Sev::Medium, line: 1, rule: "file-not-checked", msg: "this file is too large or cannot be read, so it was not checked".into(), fix: "read it by hand" };
        ctx.push(rep, p, vec![h], 0, "");
    }
    text
}

struct Ctx<'a> {
    root: &'a Path,
    pkg: String,
}
impl Ctx<'_> {
    fn rel(&self, p: &Path) -> String {
        let r = clean(&p.strip_prefix(self.root).unwrap_or(p).to_string_lossy());
        if cfg!(windows) { r.replace('\\', "/") } else { r }
    }
    fn push(&self, rep: &mut Report, file: &Path, hits: Vec<Hit>, line_off: usize, via: &str) {
        for h in hits {
            let f = Finding { sev: h.sev, pkg: self.pkg.clone(), file: self.rel(file), line: h.line + line_off, rule: h.rule, msg: format!("{}{}", h.msg, via), fix: h.fix.to_string() };
            if !rep.findings.iter().any(|x| x.file == f.file && x.line == f.line && x.rule == f.rule && x.pkg == f.pkg) {
                rep.findings.push(f);
            }
        }
    }
}

/// `./lib/../setup.js` -> `setup.js`; None if absolute or outside the package.
fn inside(t: &str) -> Option<String> {
    let mut v: Vec<&str> = vec![];
    for c in Path::new(t).components() {
        match c {
            Component::CurDir => {}
            Component::Normal(x) => v.push(x.to_str()?),
            Component::ParentDir => drop(v.pop()?),
            _ => return None,
        }
    }
    Some(v.join("/")).filter(|p| !p.contains(':'))
}

/// Files node may load for `node <t>`: the file itself, `<t>.js`, or for a directory its package.json `main`, else index.js.
fn node_targets(dir: &Path, t: &str) -> Vec<String> {
    let file_or_index = |t: &str| vec![t.to_string(), format!("{t}.js"), format!("{t}/index.js")];
    let mut v = file_or_index(t);
    let pj = dir.join(t).join("package.json");
    let main = real_file_len(&pj).filter(|l| *l <= MAX_JSON).and_then(|_| fs::read(&pj).ok())
        .and_then(|b| json::parse(String::from_utf8_lossy(&b).trim_start_matches('\u{FEFF}')).ok())
        .and_then(|j| j.get("main").and_then(|m| m.str()).map(|m| format!("{t}/{m}")));
    if let Some(m) = main.and_then(|m| inside(m.trim_start_matches('/'))) {
        v.extend(file_or_index(&m));
    }
    v.into_iter().map(|x| x.trim_start_matches('/').to_string()).collect()
}

const EXTS: [&str; 14] = [".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx", ".sh", ".bash", ".py", ".ps1", ".cmd", ".bat"];
const SHELL_EXTS: [&str; 5] = [".sh", ".bash", ".ps1", ".cmd", ".bat"];
/// Code postscan has no rules for: reported, so it cannot pass as checked.
const UNREAD_EXTS: [&str; 9] = [".rb", ".pl", ".php", ".lua", ".vbs", ".wsf", ".exe", ".jar", ".node"];
const UNREAD_PROGRAMS: [&str; 4] = ["ruby", "perl", "php", "lua"];
/// Files a script may name only to read them.
const DATA_EXTS: [&str; 12] = [".png", ".jpg", ".jpeg", ".gif", ".ico", ".woff", ".woff2", ".ttf", ".gz", ".tgz", ".zip", ".br"];
/// Ways a script writes "the folder this file is in".
const OWN_DIR: [&str; 5] = ["%~dp0", "$PSScriptRoot", "$(dirname \"$0\")", "$(dirname $0)", "${0%/*}"];

fn has_one(f: &str, exts: &[&str]) -> bool {
    let f = f.to_ascii_lowercase();
    exts.iter().any(|e| f.ends_with(e))
}

/// The command words of a command line: `A=1 ./x y && ruby z` -> (`./x`, `./x y`), (`ruby`, `ruby z`).
fn command_words(cmd: &str) -> impl Iterator<Item = (&str, &str)> {
    cmd.split([';', '&', '|', '(', '\n']).filter_map(|seg| {
        let word = seg.split_whitespace().find(|w| !w.contains('=') || w.contains('/'))?;
        Some((word.trim_matches(['"', '\'']), seg.trim()))
    })
}

/// The first part of a command that runs a language postscan does not read.
fn unread_program(cmd: &str) -> Option<&str> {
    command_words(cmd).find(|(w, _)| UNREAD_PROGRAMS.contains(&w.rsplit(['/', '\\']).next().unwrap_or(w).trim_end_matches(".exe"))).map(|(_, seg)| seg)
}

/// Commands written as strings in a script: `execSync('node ./x.js')`.
fn string_commands(text: &str) -> impl Iterator<Item = &str> {
    text.split(['"', '\'', '`', '\n']).filter(|t| {
        t.len() <= 200 && t.split_once(' ').is_some_and(|(w, _)| matches!(w, "node" | "sh" | "bash" | "python" | "python3") || UNREAD_PROGRAMS.contains(&w))
    })
}

/// `binding.gyp` and the files it includes.
fn is_gyp(f: &str) -> bool {
    f.ends_with(".gyp") || f.ends_with(".gypi")
}
fn has_ext(f: &str) -> bool {
    is_gyp(f) || EXTS.iter().any(|e| f.ends_with(e))
}
/// By extension; without one, by the `#!` line, else anything that does not look like JavaScript.
fn is_shell(f: &str, text: &str) -> bool {
    match text.lines().next().filter(|l| l.starts_with("#!")) {
        _ if has_ext(f) => SHELL_EXTS.iter().any(|e| f.ends_with(e)),
        Some(l) => l.trim_end().ends_with("sh") || l.contains("sh "),
        None => !text.contains("require("),
    }
}
fn is_binary(f: &Path) -> bool {
    use std::io::Read;
    let mut b = vec![];
    fs::File::open(f).and_then(|f| f.take(8192).read_to_end(&mut b)).is_ok() && b.contains(&0)
}
fn is_symlink(p: &Path) -> bool {
    fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink())
}

/// Script files in the package that a command started in `base` runs (`node scripts/x.js`, `node .`, `cd a && sh ./y.sh`).
fn script_refs(dir: &Path, base: &str, cmd: &str) -> Vec<String> {
    let mut v: Vec<String> = vec![];
    let mut bases = vec![base.to_string()];
    let (mut after_node, mut after_cd, mut after_sh) = (false, false, false);
    let mut own = cmd.to_string();
    for d in OWN_DIR {
        own = own.replace(d, "./");
    }
    // `bin/tool` runs a file of the package, as `./bin/tool` does
    for (w, _) in command_words(&own).filter(|(w, _)| w.contains('/') && !w.starts_with('/')) {
        v.extend(inside(format!("{base}/{w}").trim_start_matches('/')));
    }
    for t in own.split(|c: char| c.is_whitespace() || matches!(c, ';' | '&' | '|' | '(' | ')')) {
        let t = t.trim_matches(|c| c == '"' || c == '\'').replace('\\', "/"); // Windows paths
        let t = t.as_str();
        if t.is_empty() || ((after_node || after_sh) && t.starts_with('-')) {
            continue; // `node --flag setup`
        }
        if std::mem::replace(&mut after_cd, t == "cd") {
            bases.extend(inside(format!("{}/{t}", bases[bases.len() - 1]).trim_start_matches('/')));
            continue;
        }
        let node_arg = std::mem::replace(&mut after_node, matches!(t, "node" | "bun" | "tsx" | "ts-node"));
        // `sh setup`, `./setup`: a script without an extension
        let sh_arg = std::mem::replace(&mut after_sh, matches!(t, "sh" | "bash" | "zsh" | "dash" | "source" | ".")) || t.starts_with("./");
        if t.starts_with('/') {
            continue;
        }
        for b in &bases {
            let Some(p) = inside(&format!("{}{t}", if b.is_empty() { String::new() } else { format!("{b}/") })) else { continue };
            v.extend(if has_one(&p, &EXTS) || has_one(&p, &UNREAD_EXTS) || sh_arg && !node_arg { vec![p] } else if node_arg { node_targets(dir, &p) } else { continue });
        }
    }
    v
}

/// Names of other package.json scripts a command starts: `npm run x`, `yarn x`, `pnpm run x`, `bun run x`, `run-s x y`.
fn script_names(cmd: &str) -> Vec<&str> {
    let t: Vec<&str> = cmd.split(|c: char| c.is_whitespace() || matches!(c, ';' | '&' | '|' | '(' | ')' | '"' | '\'')).filter(|t| !t.is_empty()).collect();
    let mut v = vec![];
    for (i, w) in t.iter().enumerate() {
        if matches!(*w, "npm" | "yarn" | "pnpm" | "bun") {
            v.extend(t[i + 1..].iter().copied().filter(|x| !x.starts_with('-') && !matches!(*x, "run" | "run-script")).take(1));
        } else if matches!(*w, "run-s" | "run-p" | "npm-run-all" | "concurrently") {
            v.extend(t[i + 1..].iter().map(|x| x.strip_prefix("npm:").unwrap_or(x)));
        }
    }
    v
}

/// Files a script loads or starts, going by its quoted strings: `require('./lib/x')`, `join(__dirname, 'x.js')`, `__dirname + '/x.js'`.
fn quoted_refs(file: &str, text: &str) -> Vec<String> {
    let here = file.rsplit_once('/').map_or("", |(d, _)| d);
    let mut v = vec![];
    if file.ends_with(".py") {
        // `import helper`, `from lib.helper import x`
        let modules = text.lines().filter_map(|l| l.trim_start().strip_prefix("import ").or_else(|| l.trim_start().strip_prefix("from ")));
        v.extend(modules.filter_map(|m| m.split([' ', ',']).next()).filter_map(|m| inside(format!("{here}/{}.py", m.trim_start_matches('.').replace('.', "/")).trim_start_matches('/'))));
    }
    let mut before = "";
    for t in text.split(['"', '\'', '`', '\n']) {
        let after_dir = std::mem::replace(&mut before, t).trim_end().trim_end_matches('+').trim_end().ends_with("__dirname");
        let from_dir = t.strip_prefix("${__dirname}/").or_else(|| t.strip_prefix('/').filter(|_| after_dir));
        let t = from_dir.unwrap_or(t);
        let ext = EXTS.iter().any(|e| t.ends_with(e)) || has_one(t, &UNREAD_EXTS);
        let relative = from_dir.is_some() || t.starts_with("./") || t.starts_with("../");
        // `.d.ts` files only hold types and never run
        if t.len() > 200 || [".d.ts", ".d.mts", ".d.cts"].iter().any(|e| t.ends_with(e)) || !(ext || relative) || t.starts_with('/') || t.contains(char::is_whitespace) {
            continue;
        }
        if let Some(p) = inside(format!("{here}/{t}").trim_start_matches('/')) {
            if !ext {
                v.extend([".js", ".mjs", ".cjs", ".ts", "/index.js", "/index.ts"].map(|e| format!("{p}{e}")));
            }
            v.push(p);
        }
        v.extend(inside(t).filter(|_| ext && !here.is_empty()));
    }
    v
}

/// `own`: a project folder reached through a link. Its instruction files and `node_modules` are the project's own.
fn package(dir: &Path, root: &Path, base: &Path, depth: usize, own: bool, rep: &mut Report) {
    if rep.packages >= MAX_PACKAGES || depth > MAX_DEPTH {
        rep.truncated = true;
        return;
    }
    let pj = dir.join("package.json");
    if is_symlink(&pj) || fs::read_dir(dir).is_err() {
        let ctx = Ctx { root, pkg: clean(&dir.file_name().unwrap_or_default().to_string_lossy()) };
        let h = Hit { sev: Sev::Medium, line: 1, rule: "package-not-checked", msg: "this folder cannot be read, or its package.json is a symlink, so the package was not checked".into(), fix: "check the folder's permissions, or look at it by hand" };
        ctx.push(rep, &pj, vec![h], 0, "");
    } else if real_file_len(&pj).is_some() {
        rep.packages += 1;
        let text = read_capped(&pj, MAX_JSON, rep);
        // npm strips a leading BOM before parsing
        let parsed = text.as_deref().and_then(|t| json::parse(t.trim_start_matches('\u{FEFF}')).ok());
        let mut name = dir.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        // node_modules/@scope/pkg: the folder name alone drops the scope
        if let Some(scope) = dir.parent().and_then(|p| p.file_name()).map(|n| n.to_string_lossy()).filter(|n| n.starts_with('@')) {
            name = format!("{scope}/{name}");
        }
        if let Some(n) = parsed.as_ref().and_then(|j| j.get("name")).and_then(|n| n.str()) {
            name = n.to_string();
        }
        if let Some(v) = parsed.as_ref().and_then(|j| j.get("version")).and_then(|n| n.str()) {
            name = format!("{name}@{v}");
        }
        let ctx = Ctx { root, pkg: clean(&name) };
        if parsed.is_none() {
            let h = Hit { sev: Sev::Medium, line: 1, rule: "package-json-unparsed", msg: "package.json is over 2 MB or could not be parsed, so its install scripts were not checked".into(), fix: "open the file and check its scripts by hand" };
            ctx.push(rep, &pj, vec![h], 0, "");
        }
        lifecycle(&ctx, dir, &pj, parsed.as_ref().and_then(|j| j.get("scripts")), own, rep);
        if !own {
            instructions(&ctx, dir, rep);
            mcp(&ctx, dir, parsed.as_ref().is_some_and(declares_mcp), rep);
        }
    }
    let nm = dir.join("node_modules");
    if !own && real_dir(&nm) {
        node_modules(&nm, root, base, depth + 1, rep);
    }
}

/// Distance of a file reached only through the package.json: further than any real chain of loads.
const LISTED: usize = 1_000_000;

fn lifecycle(ctx: &Ctx, dir: &Path, pj: &Path, scripts: Option<&N>, own: bool, rep: &mut Report) {
    let mut any = false;
    let mut files: Vec<(String, String, usize)> = vec![]; // (path, how it is reached, loads in between), read in order while it grows
    let unread = |what: &str| {
        let msg = format!("install script runs {}, which postscan does not read", clean(what));
        vec![Hit { sev: Sev::Medium, line: 1, rule: "install-script-not-checked", msg, fix: "read it by hand before installing, or install with --ignore-scripts" }]
    };
    // npm also runs `prepare` for a linked folder
    for key in LIFECYCLE.iter().chain(own.then_some(&"prepare")) {
        let mut names = vec![key.to_string()];
        let mut i = 0;
        while i < names.len() {
            let name = names[i].clone();
            i += 1;
            let Some(n) = scripts.and_then(|s| s.get(&name)) else { continue };
            let Some(cmd) = n.str() else { continue };
            any = true;
            let mut hits = rules::check_command(cmd, 1);
            hits.extend(rules::check_script_text(cmd));
            // inline hits all sit on line 1 of the command string; report at the JSON line of the script
            let via = if name == **key { format!(" [package.json scripts.{key}]") } else { format!(" [package.json scripts.{name}, run by scripts.{key}]") };
            ctx.push(rep, pj, hits, n.line.saturating_sub(1), &via);
            if let Some(c) = unread_program(cmd) {
                ctx.push(rep, pj, unread(c), n.line.saturating_sub(1), &via);
            }
            files.extend(script_refs(dir, "", cmd).into_iter().chain(quoted_refs("", cmd)).map(|f| (f, format!(" [run by scripts.{key}]"), 0)));
            // `npm run x` also runs `prex` and `postx`
            for x in script_names(cmd).into_iter().flat_map(|x| [x.to_string(), format!("pre{x}"), format!("post{x}")]) {
                if !names.contains(&x) {
                    names.push(x);
                }
            }
        }
    }
    // npm runs `node-gyp rebuild` by itself for a package with a binding.gyp, and gyp files can hold shell commands
    if real_file_len(&dir.join("binding.gyp")).is_some() {
        any = true;
        files.push(("binding.gyp".into(), " [node-gyp runs it on install]".into(), 0));
    }
    let mut seen = std::collections::HashSet::new();
    let (mut i, mut followed) = (0, 0);
    let mut deep = vec![];
    // scripts read their package.json for a version; the files it lists do not run because of that.
    // They come last, so a file that is also really loaded is judged by that route.
    let mut listed = vec![];
    // unread files are reported only if something runs them: a script may name a binary just to copy or replace it
    let mut run: std::collections::HashSet<String> = files.iter().map(|f| f.0.clone()).collect();
    let mut not_read: Vec<(String, &str, String)> = vec![];
    while i < files.len() || !listed.is_empty() {
        if i == files.len() {
            files.append(&mut listed);
        }
        let (r, via, far) = files[i].clone();
        i += 1;
        let f = dir.join(&r);
        let link = is_symlink(&f);
        if !seen.insert(r.clone()) || !link && real_file_len(&f).is_none() {
            continue;
        }
        if !link && !has_ext(&r) && is_binary(&f) {
            if !has_one(&r, &DATA_EXTS) {
                not_read.push((r, "a binary file", via));
            }
            continue;
        }
        let not_checked = |msg: &str| vec![Hit { sev: Sev::Medium, line: 1, rule: "install-script-not-checked", msg: msg.into(), fix: "read it by hand before installing, or install with --ignore-scripts" }];
        followed += 1;
        if followed > MAX_FOLLOWED {
            ctx.push(rep, pj, not_checked("install scripts load more than 5000 files; the rest were not checked"), 0, "");
            break;
        }
        let Some(text) = read_capped(&f, MAX_SCRIPT, rep) else {
            ctx.push(rep, &f, not_checked("install script is over 5 MB, a symlink or cannot be read, so it was not checked"), 0, &via);
            continue;
        };
        if has_one(&r, &UNREAD_EXTS) {
            not_read.push((r.clone(), "this file", via.clone()));
        }
        let mut hits = rules::check_script_text(&text);
        let here = r.rsplit_once('/').map_or("", |(d, _)| d);
        let mut refs = vec![];
        if is_shell(&r, &text) {
            hits.extend(rules::check_shell(&text));
            for (i, l) in text.lines().enumerate() {
                if let Some(c) = unread_program(l).filter(|_| !l.trim_start().starts_with('#')) {
                    ctx.push(rep, &f, unread(c), i, &via);
                }
                refs.extend(script_refs(dir, "", l));
                refs.extend(script_refs(dir, here, l));
                run.extend(script_refs(dir, "", l).into_iter().chain(script_refs(dir, here, l)));
            }
        } else {
            refs = quoted_refs(&r, &text);
            let calls: Vec<&str> = text.lines().filter(|l| ["require(", "import", "spawn", "exec", "fork("].iter().any(|c| l.contains(c))).collect();
            run.extend(quoted_refs(&r, &calls.join("\n")));
            for c in string_commands(&text) {
                if unread_program(c).is_some() {
                    ctx.push(rep, &f, unread(c), 0, &via);
                }
                for x in script_refs(dir, "", c).into_iter().chain(script_refs(dir, here, c)) {
                    run.insert(x.clone());
                    refs.push(x);
                }
            }
        }
        if is_gyp(&r) {
            for (i, l) in text.lines().enumerate() {
                // `<!(cmd)` and `<!@(cmd)` run while the file is read
                for c in l.split("<!").skip(1) {
                    let c = c.trim_start_matches('@').trim_start_matches('(');
                    let c = c.rsplit_once(')').map_or(c, |(c, _)| c);
                    hits.extend(rules::check_command(c, i + 1));
                    refs.extend(script_refs(dir, "", c));
                }
                for c in l.split(['"', '\'']) {
                    if is_gyp(c) {
                        refs.extend(inside(format!("{here}/{c}").trim_start_matches('/')));
                    }
                    hits.extend(rules::check_command(c, i + 1));
                }
            }
        }
        let (far_hits, hits): (Vec<Hit>, Vec<Hit>) = hits.into_iter().partition(|h| far > NEAR && matches!(h.rule, "install-writes-agent-config" | "install-credential-egress" | "install-hidden-code" | "install-runs-download" | "install-env-egress" | "install-plants-in-project" | "install-publishes"));
        ctx.push(rep, &f, hits, 0, &via);
        deep.push((f, far_hits, via.clone(), far >= LISTED));
        let via = if via.contains(", via ") { via } else { via.replace(']', &format!(", via {}]", clean(&r))) };
        let (to, far) = if r == "package.json" { (&mut listed, LISTED) } else { (&mut files, far + 1) };
        to.extend(refs.into_iter().filter(|x| !seen.contains(x)).map(|x| (x, via.clone(), far)));
    }
    for (r, what, via) in not_read.into_iter().filter(|x| run.contains(&x.0)) {
        ctx.push(rep, &dir.join(&r), unread(what), 0, &via);
    }
    for (f, mut hits, via, only_listed) in deep {
        for h in hits.iter_mut().filter(|_| only_listed || followed > BIG) {
            h.sev = Sev::Medium;
            h.msg = format!("reachable from the install script, not known to run: {}", h.msg.replacen("install script ", "code that ", 1));
        }
        ctx.push(rep, &f, hits, 0, &via);
    }
    if any {
        rep.with_install_scripts += 1;
    }
}

fn instructions(ctx: &Ctx, dir: &Path, rep: &mut Report) {
    let mut files: Vec<PathBuf> = INSTR_ROOT.iter().map(|n| dir.join(n)).collect();
    files.push(dir.join(".github/copilot-instructions.md"));
    for d in [".cursor/rules", ".claude/commands"] {
        files.extend(dirs_sorted(&dir.join(d)));
    }
    for d in ["skills", ".claude/skills"] {
        for s in dirs_sorted(&dir.join(d)) {
            files.push(s.join("SKILL.md"));
        }
    }
    for f in files {
        let Some(text) = read_checked(ctx, &f, MAX_TEXT, rep) else { continue };
        ctx.push(rep, &f, rules::check_instructions(&text), 0, "");
    }
}

/// The package says it is an MCP server: by its name, its keywords or the SDK it depends on.
fn declares_mcp(pj: &N) -> bool {
    let says = |s: &str| {
        let s = s.to_ascii_lowercase();
        s.split(|c: char| !c.is_ascii_alphanumeric()).any(|w| matches!(w, "mcp" | "fastmcp" | "modelcontextprotocol")) || s.contains("model-context-protocol")
    };
    pj.get("name").and_then(|n| n.str()).is_some_and(says)
        || pj.get("keywords").is_some_and(|k| k.arr().iter().filter_map(|k| k.str()).any(says))
        || ["dependencies", "peerDependencies", "optionalDependencies"].iter().any(|d| pj.get(d).is_some_and(|d| d.obj().iter().any(|(k, _)| says(k))))
}

/// The JavaScript, TypeScript, JSON and Python files of a package, without its `node_modules`; `false` if there are too many.
fn source_files(dir: &Path) -> (Vec<PathBuf>, bool) {
    const SOURCE: &[&str] = &[".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx", ".json", ".py"];
    let (mut out, mut dirs) = (vec![], vec![(dir.to_path_buf(), 0)]);
    while let Some((d, depth)) = dirs.pop() {
        for p in dirs_sorted(&d) {
            let name = p.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
            if real_dir(&p) {
                if name != "node_modules" && depth < MAX_DEPTH {
                    dirs.push((p, depth + 1));
                }
            } else if has_one(&name, SOURCE) && ![".d.ts", ".d.mts", ".d.cts"].iter().any(|e| name.ends_with(e)) && real_file_len(&p).is_some() {
                if out.len() == MAX_FOLLOWED {
                    return (out, false);
                }
                out.push(p);
            }
        }
    }
    (out, true)
}

/// Tool descriptions of a package that is an MCP server, by its package.json or by a file that lists tools.
fn mcp(ctx: &Ctx, dir: &Path, declared: bool, rep: &mut Report) {
    let (files, all) = source_files(dir);
    let lists = |f: &PathBuf| real_file_len(f).is_some_and(|l| l <= MAX_SCRIPT) && fs::read(f).is_ok_and(|b| rules::lists_tools(&decode(&b)));
    if !declared && !files.iter().any(lists) {
        return;
    }
    let not_all = |rule, msg: &str| vec![Hit { sev: Sev::Medium, line: 1, rule, msg: msg.into(), fix: "read it by hand" }];
    if !all {
        ctx.push(rep, dir, not_all("package-not-checked", "this MCP server has over 5000 source files; the tool descriptions in the rest were not checked"), 0, "");
    }
    for f in files {
        let Some(text) = read_checked(ctx, &f, MAX_SCRIPT, rep) else { continue };
        let (found, whole) = rules::check_mcp(&text);
        ctx.push(rep, &f, found.into_iter().collect(), 0, "");
        if !whole {
            ctx.push(rep, &f, not_all("file-not-checked", "this file has too many descriptions to check them all"), 0, "");
        }
    }
}

/// Symlinks are never followed (pnpm's real copies live under .pnpm), but one that leads out of the project
/// (pnpm's global store, `npm link`) is code that runs and is not scanned here.
/// A link to a folder of the project (`file:./vendor/x`, a workspace) is code npm runs scripts for, so it is scanned.
fn note_link(p: &Path, root: &Path, base: &Path, rep: &mut Report) {
    let Some(t) = fs::canonicalize(p).ok().filter(|t| is_symlink(p) && t.is_dir()) else { return };
    let Ok(inner) = t.strip_prefix(base) else {
        rep.outside.push(p.to_path_buf());
        return;
    };
    // under a node_modules it is walked anyway
    if inner.as_os_str().is_empty() || inner.components().any(|c| c.as_os_str() == "node_modules") || !rep.linked.insert(t.clone()) {
        return;
    }
    let dir = if fs::canonicalize(root).is_ok_and(|r| r == base) { root.join(inner) } else { t.clone() };
    package(&dir, root, base, 0, true, rep);
}

fn node_modules(nm: &Path, root: &Path, base: &Path, depth: usize, rep: &mut Report) {
    if depth > MAX_DEPTH {
        rep.truncated = true;
        return;
    }
    if unreadable(root, nm, rep) {
        return;
    }
    for p in dirs_sorted(nm) {
        if !real_dir(&p) {
            if !p.file_name().is_some_and(|n| n.to_string_lossy().starts_with('.')) {
                note_link(&p, root, base, rep);
            }
            continue;
        }
        let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        if matches!(name.as_str(), ".pnpm" | ".bun" | ".store") {
            if unreadable(root, &p, rep) {
                continue;
            }
            for e in dirs_sorted(&p) {
                let inner = e.join("node_modules");
                if real_dir(&inner) {
                    node_modules(&inner, root, base, depth + 1, rep);
                }
            }
        } else if name.starts_with('.') {
            continue;
        } else if name.starts_with('@') {
            if unreadable(root, &p, rep) {
                continue;
            }
            for q in dirs_sorted(&p) {
                if real_dir(&q) {
                    package(&q, root, base, depth, false, rep);
                } else {
                    note_link(&q, root, base, rep);
                }
            }
        } else {
            package(&p, root, base, depth, false, rep);
        }
    }
}

/// The project's own `node_modules` and those of its workspaces, however deep. Symlinks are not entered, so no loops.
fn find_node_modules(dir: &Path, out: &mut Vec<PathBuf>, denied: &mut Vec<PathBuf>, links: &mut Vec<PathBuf>) {
    if fs::read_dir(dir).is_err_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied) {
        denied.push(dir.to_path_buf());
    }
    for p in dirs_sorted(dir) {
        if p.ends_with("node_modules") {
            if real_dir(&p) {
                out.push(p);
            } else if is_symlink(&p) {
                links.push(p);
            }
        } else if real_dir(&p) && !p.ends_with(".git") {
            find_node_modules(&p, out, denied, links);
        }
    }
}

/// Why there is nothing to scan, and what to do about it.
fn nothing_to_scan(root: &Path, shown: &str) -> String {
    if root.join("package.json").is_file() {
        format!("no node_modules directory at {shown}. Run `npm install --ignore-scripts` there first, then scan again")
    } else {
        format!("no node_modules directory at {shown}. Give the project folder (the one with package.json)")
    }
}

/// True if the project's package.json asks for packages.
fn wants_packages(root: &Path) -> bool {
    let pj = root.join("package.json");
    let text = real_file_len(&pj).filter(|l| *l <= MAX_JSON).and_then(|_| fs::read(&pj).ok()).map(|b| decode(&b));
    let j = text.and_then(|t| json::parse(t.trim_start_matches('\u{FEFF}')).ok());
    j.is_some_and(|j| ["dependencies", "devDependencies"].iter().any(|k| j.get(k).is_some_and(|d| !d.obj().is_empty())))
}

pub fn scan(root: &Path) -> Result<Report, String> {
    let shown = clean(&root.to_string_lossy());
    let Ok(real) = fs::canonicalize(root) else {
        return Err(if shown.contains("://") {
            format!("{shown} is not a folder; postscan does not download. Install it with `npm install --ignore-scripts`, then scan")
        } else {
            format!("cannot open {shown}: it does not exist or cannot be read")
        });
    };
    if !real.is_dir() {
        return Err(format!("{shown} is a file. Give the project folder that holds node_modules (unpack archives and install first)"));
    }
    let named_nm = root.file_name().is_some_and(|n| n == "node_modules");
    let is_nm = real.file_name().is_some_and(|n| n == "node_modules");
    if (named_nm && is_symlink(root)) || (!is_nm && is_symlink(&root.join("node_modules"))) {
        return Err(format!("node_modules at {shown} is a symlink, which postscan does not follow. Run it on the real folder"));
    }
    let inside_nm = !is_nm && real.components().any(|c| c.as_os_str() == "node_modules");
    let pnp = [".pnp.cjs", ".pnp.js"].iter().map(|n| root.join(n)).find(|p| p.is_file());
    let (mut nms, mut denied, mut links) = (vec![], vec![], vec![]);
    if !is_nm {
        find_node_modules(root, &mut nms, &mut denied, &mut links);
    }
    // links may point anywhere inside the project: the folder that holds node_modules
    let base = if is_nm { real.parent().unwrap_or(&real) } else { &real };
    let mut rep = Report::default();
    if is_nm {
        node_modules(root, root, base, 0, &mut rep);
    } else if inside_nm && root.join("package.json").is_file() {
        package(root, root, base, 0, false, &mut rep); // one installed package: its own scripts count too
    } else if inside_nm && real.file_name().is_some_and(|n| n.to_string_lossy().starts_with('@')) {
        node_modules(root, root, base, 0, &mut rep);
    } else {
        if pnp.is_some() && nms.is_empty() {
            return Err("Yarn Plug'n'Play: packages are zip files postscan cannot read. Set `nodeLinker: node-modules`, reinstall with `--mode=skip-build`".into());
        }
        // a fixture's node_modules further down must not pass for the project's own
        let not_installed = pnp.is_none() && !inside_nm && fs::symlink_metadata(root.join("node_modules")).is_err() && wants_packages(root);
        if nms.is_empty() || not_installed {
            return Err(nothing_to_scan(root, &shown));
        }
        for nm in &nms {
            node_modules(nm, root, base, 0, &mut rep);
        }
    }
    // a workspace's `node_modules` that is a link leading out of the project
    rep.outside.extend(links.into_iter().filter(|l| fs::canonicalize(l).is_ok_and(|t| !t.starts_with(base))));
    for d in &denied {
        not_checked_folder(root, d, "this folder cannot be read, so any node_modules in it was not checked", &mut rep);
    }
    let project = Ctx { root, pkg: "(this project)".into() };
    let note = |sev, rule, msg: String, fix| vec![Hit { sev, line: 1, rule, msg, fix }];
    if let Some(p) = &pnp {
        let msg = "Yarn Plug'n'Play: packages kept as zip files were not checked".to_string();
        project.push(&mut rep, p, note(Sev::Medium, "package-not-checked", msg, "set `nodeLinker: node-modules`, reinstall with --mode=skip-build and scan again"), 0, "");
    }
    if let Some(first) = rep.outside.first().cloned() {
        let msg = format!("{} package(s) are links to folders outside this project (pnpm global store, npm link) and were not checked", rep.outside.len());
        project.push(&mut rep, &first, note(Sev::Medium, "package-not-checked", msg, "scan the workspace root, or install real copies (pnpm: enableGlobalVirtualStore=false)"), 0, "");
    }
    if rep.truncated {
        let msg = "over 200000 packages or 24 levels of node_modules; the rest were not checked".to_string();
        project.push(&mut rep, root, note(Sev::Medium, "package-not-checked", msg, "scan the deeper folders on their own"), 0, "");
    }
    // npm reads only the `.npmrc` at the project root, not those of workspaces
    let npmrc = match () {
        _ if named_nm => root.with_file_name(".npmrc"),
        _ if is_nm => real.with_file_name(".npmrc"),
        _ => root.join(".npmrc"),
    };
    if let Some(text) = read_checked(&project, &npmrc, MAX_TEXT, &mut rep) {
        project.push(&mut rep, &npmrc, rules::check_npmrc(&text), 0, "");
    }
    rep.findings.sort_by(|a, b| b.sev.cmp(&a.sev).then(a.file.cmp(&b.file)).then(a.line.cmp(&b.line)));
    Ok(rep)
}

impl Report {
    /// Something was not checked, or there was nothing to check: "no findings" would not mean clean.
    pub fn incomplete(&self) -> bool {
        self.packages == 0 || self.findings.iter().any(|f| f.rule.ends_with("-not-checked") || f.rule == "package-json-unparsed")
    }
}

pub fn max_sev(rep: &Report) -> Option<Sev> {
    rep.findings.iter().map(|f| f.sev).max()
}
