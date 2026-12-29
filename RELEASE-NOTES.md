# v0.1.28

- New rule `install-plants-in-project`: an install script that writes into the project that installs it. HIGH for CI workflows and editor auto-run files (`.vscode/tasks.json`, `.envrc`), MEDIUM for git hooks and `package.json` scripts.
- New rule `install-publishes`, HIGH: an install script that publishes or pushes with your logins (`npm publish`, `git push`, `cargo publish`, `gh repo create`, ...).
- New rule `mcp-tool-orders`, HIGH: an MCP server whose tool descriptions give the model orders.
- A scan now reads the source files of every package to find MCP servers, so it takes longer. A source file of an MCP server over 5 MB is reported as `file-not-checked` (exit 2).
- A whole environment sent as form data, or copied to another name in Python first, is found (`install-env-egress`).
- On 2,958 normal packages: no new HIGH, and 6 new MEDIUM `file-not-checked` for files over 5 MB. The scan took 201 seconds instead of 195.

# v0.1.27

- New rule `install-writes-shell-startup`: an install script that writes to `.bashrc`, `.zshrc`, `$PROFILE` and the like. MEDIUM, and HIGH when the script also holds a download command.
- Found by the [comparison](https://github.com/abdelrahmanwesamgad/repo-check-comparison), where v0.1.26 missed this case. On 2,958 normal packages the rule fires once, on netlify-cli, whose shell completion setup asks first.

# v0.1.25

Exit codes are the same as in v0.1.24.

## Fixed

- A scoped package (`@scope/name`) whose package.json cannot be parsed is now named `@scope/name` in the report, not just `name`.
- The message for a forgotten `scan` (`postscan .`) no longer ends in a double period.

# v0.1.24

## Licence change

postscan is now under the MIT License plus the Commons Clause: free to use, change and share, but not to sell. Versions up to commit db5b1dc (release v0.1.23) were under the plain MIT License and stay that way.

## Exit codes changed: this can change your CI

A scan can now fail where v0.1.23 passed. The full table is in the README and in `postscan --help`.

| Case | v0.1.23 | v0.1.24 |
|---|---|---|
| Dependencies not installed, but a `node_modules` deeper down exists | 0 | 2 |
| Dependencies not installed, no `node_modules` at all | 2 | 2 |
| Only packages linked from outside the project (pnpm global store, `npm link`), or some of them | 0 | 2 |
| Yarn PnP with `.yarn/unplugged` packages | 0 | 2 |
| Yarn PnP without any `node_modules` | 2 | 2 |
| Unreadable `node_modules`, `@scope` or other folder | 0 | 2 |
| Depth limit reached (24 levels of `node_modules`) | 0 | 2 |
| An install script runs Ruby, Perl, PHP, Lua, a binary or another file postscan does not read | 0, or 1 with a HIGH finding | 2 |
| Empty `node_modules` (0 packages) | 0 | 2 |
| A `package.json`, install script, instruction file or `.npmrc` that is too large, unreadable or cannot be parsed | 0, or 1 with a HIGH finding | 2 |

An incomplete scan exits 2 even when it has HIGH findings. All findings are still printed.
A too-large file inside a dependency counts as incomplete too. On 13 freshly installed trees (below 1,000 packages each, npm, npm workspaces and pnpm) none had such a file, and every exit code matched v0.1.23 (checked again with the final code).
The GitHub Action writes the number of packages scanned to its job summary.

## Fixed: false clean results

- `scan` run inside `node_modules` or inside a package read nothing and said clean. It now scans, including that package's own scripts.
- A deeper `node_modules` (a test fixture) no longer stands in for dependencies that are not installed.
- Links out of the project, unreadable folders, Yarn PnP zips and the depth limit are reported instead of skipped silently.
- A folder of the project linked into `node_modules` (`file:./vendor/x`, a workspace) is scanned, with its `prepare` script.
- Workspaces are found at any depth, not only 6 folders.
- Commands written as strings in a script (`execSync('node ./x.js')`), commands like `bin/tool`, and paths written with `%~dp0`, `$PSScriptRoot` or `$(dirname "$0")` are followed.
- Install scripts in `.ps1`, `.cmd` and `.bat` files are read, also as UTF-16 with a byte order mark.

## Smaller fixes

- A path that is not valid UTF-8 no longer crashes.
- `--help`, `-h`, `help`, `--version`, `-V` and `version` work and exit 0.
- Unknown commands and options are named in the error.
- A URL, a file or a missing path gets an error that says what to do.
