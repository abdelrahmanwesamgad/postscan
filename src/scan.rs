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
const LIFECYCLE: &[&str] = &["preinstall", "install", "postinstall"];
const INSTR_ROOT: &[&str] = &["AGENTS.md", "CLAUDE.md", "GEMINI.md", "SKILL.md", ".cursorrules", ".windsurfrules"];

#[derive(Default)]
pub struct Report {
    pub findings: Vec<Finding>,
    pub packages: usize,
    pub with_install_scripts: usize,
    pub skipped_large: usize,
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
    fs::read(p).ok().map(|b| String::from_utf8_lossy(&b).into_owned())
}

struct Ctx<'a> {
    root: &'a Path,
    pkg: String,
}
impl Ctx<'_> {
    fn rel(&self, p: &Path) -> String {
        clean(&p.strip_prefix(self.root).unwrap_or(p).to_string_lossy())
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

/// Script files in the package that a lifecycle command runs (`node scripts/x.js`, `node .`, `sh ./y.sh`).
fn script_refs(dir: &Path, cmd: &str) -> Vec<String> {
    const EXTS: [&str; 6] = [".js", ".mjs", ".cjs", ".sh", ".bash", ".py"];
    let mut v: Vec<String> = vec![];
    let mut after_node = false;
    for t in cmd.split(|c: char| c.is_whitespace() || matches!(c, ';' | '&' | '|' | '(' | ')')) {
        let t = t.trim_matches(|c| c == '"' || c == '\'');
        if t.is_empty() || (after_node && t.starts_with('-')) {
            continue; // `node --flag setup`
        }
        let node_arg = std::mem::replace(&mut after_node, t == "node");
        let Some(p) = inside(t) else { continue };
        let refs = if EXTS.iter().any(|e| p.ends_with(e)) { vec![p] } else if node_arg { node_targets(dir, &p) } else { continue };
        for r in refs {
            if !v.contains(&r) {
                v.push(r);
            }
        }
    }
    v
}

fn package(dir: &Path, root: &Path, depth: usize, rep: &mut Report) {
    if rep.packages >= MAX_PACKAGES || depth > MAX_DEPTH {
        return;
    }
    let pj = dir.join("package.json");
    if real_file_len(&pj).is_some() {
        rep.packages += 1;
        let text = read_capped(&pj, MAX_JSON, rep);
        // npm strips a leading BOM before parsing
        let parsed = text.as_deref().and_then(|t| json::parse(t.trim_start_matches('\u{FEFF}')).ok());
        let mut name = dir.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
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
        if let Some(scripts) = parsed.as_ref().and_then(|j| j.get("scripts")) {
            lifecycle(&ctx, dir, &pj, scripts, rep);
        }
        instructions(&ctx, dir, rep);
    }
    let nm = dir.join("node_modules");
    if real_dir(&nm) {
        node_modules(&nm, root, depth + 1, rep);
    }
}

fn lifecycle(ctx: &Ctx, dir: &Path, pj: &Path, scripts: &N, rep: &mut Report) {
    let mut any = false;
    for key in LIFECYCLE {
        let Some(n) = scripts.get(key) else { continue };
        let Some(cmd) = n.str() else { continue };
        any = true;
        let via = format!(" [package.json scripts.{key}]");
        let mut hits = rules::check_command(cmd, 1);
        hits.extend(rules::check_script_text(cmd));
        // inline hits all sit on line 1 of the command string; report at the JSON line of the script
        ctx.push(rep, pj, hits, n.line.saturating_sub(1), &via);
        for r in script_refs(dir, cmd) {
            let f = dir.join(&r);
            let via = format!(" [run by scripts.{key}]");
            let Some(text) = read_capped(&f, MAX_SCRIPT, rep) else {
                if real_file_len(&f).is_some() {
                    let h = Hit { sev: Sev::Medium, line: 1, rule: "install-script-not-checked", msg: "install script is over 5 MB or cannot be read, so it was not checked".into(), fix: "read it by hand before installing, or install with --ignore-scripts" };
                    ctx.push(rep, &f, vec![h], 0, &via);
                }
                continue;
            };
            let mut hits = rules::check_script_text(&text);
            if r.ends_with(".sh") || r.ends_with(".bash") {
                for (i, l) in text.lines().enumerate() {
                    hits.extend(rules::check_command(l, i + 1));
                }
            }
            ctx.push(rep, &f, hits, 0, &via);
        }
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
        let Some(text) = read_capped(&f, MAX_TEXT, rep) else { continue };
        ctx.push(rep, &f, rules::check_instructions(&text), 0, "");
    }
}

fn node_modules(nm: &Path, root: &Path, depth: usize, rep: &mut Report) {
    if depth > MAX_DEPTH {
        return;
    }
    for p in dirs_sorted(nm) {
        if !real_dir(&p) {
            continue; // symlinks are never followed (pnpm's real copies live under .pnpm)
        }
        let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        if name == ".pnpm" {
            for e in dirs_sorted(&p) {
                let inner = e.join("node_modules");
                if real_dir(&inner) {
                    node_modules(&inner, root, depth + 1, rep);
                }
            }
        } else if name.starts_with('.') {
            continue;
        } else if name.starts_with('@') {
            for q in dirs_sorted(&p) {
                if real_dir(&q) {
                    package(&q, root, depth, rep);
                }
            }
        } else {
            package(&p, root, depth, rep);
        }
    }
}

pub fn scan(root: &Path) -> Result<Report, String> {
    let nm = if root.file_name().is_some_and(|n| n == "node_modules") { root.to_path_buf() } else { root.join("node_modules") };
    if !real_dir(&nm) {
        return Err(format!("no node_modules directory at {}", clean(&root.to_string_lossy())));
    }
    let mut rep = Report::default();
    node_modules(&nm, root, 0, &mut rep);
    rep.findings.sort_by(|a, b| b.sev.cmp(&a.sev).then(a.file.cmp(&b.file)).then(a.line.cmp(&b.line)));
    Ok(rep)
}

pub fn max_sev(rep: &Report) -> Option<Sev> {
    rep.findings.iter().map(|f| f.sev).max()
}
