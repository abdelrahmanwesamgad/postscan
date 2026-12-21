//! postscan: read-only scan of node_modules for AI-agent-related install-time risks. std only.
pub mod json;
pub mod rules;
pub mod scan;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Sev {
    Low,
    Medium,
    High,
}

impl Sev {
    pub fn name(self) -> &'static str {
        match self {
            Sev::Low => "LOW",
            Sev::Medium => "MEDIUM",
            Sev::High => "HIGH",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Finding {
    pub sev: Sev,
    pub pkg: String,
    pub file: String,
    pub line: usize,
    pub rule: &'static str,
    pub msg: String,
    pub fix: String,
}

/// Make attacker-controlled text safe to print: control, bidi and invisible characters become `\u{..}`; length capped.
pub fn clean(s: &str) -> String {
    let mut o = String::new();
    for (n, c) in s.chars().enumerate() {
        if n >= 160 {
            o.push_str("...");
            break;
        }
        if c.is_control() || rules::is_invisible(c) {
            o.push_str(&format!("\\u{{{:04x}}}", c as u32));
        } else {
            o.push(c);
        }
    }
    o
}
