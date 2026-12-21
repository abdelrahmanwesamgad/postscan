# Contributing

Small project, small rules. `cargo test`, `cargo clippy --all-targets` and `cargo build --release` must pass. No dependencies (dev: tempfile).

Layout: `src/rules.rs` (all detections, pure text in, hits out), `src/scan.rs` (node_modules walk, caps, symlink policy), `src/json.rs` (tiny JSON parser with line numbers), `src/main.rs` (CLI), `tests/rules.rs` (rule cases), `tests/cli.rs` (end-to-end, hostile-input cases).

Rules for a new detection:
- It needs positive AND negative cases in `tests/rules.rs`. A rule without a "this ordinary thing must stay clean" test will not be merged.
- Only fake values (`example.invalid`, made-up names). Never a real credential or a real malicious payload in a test.
- Detections are string/shape matches on text. Do not add scoring, and do not add anything that executes, resolves or fetches what it reads.
- Anything printed from a scanned tree goes through `clean()`.
