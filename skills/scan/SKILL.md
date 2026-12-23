---
name: scan
description: Scan the current project with isec (gitleaks, SonarQube, Trivy, Grype, zizmor, govulncheck) and explain what it finds, without changing anything. Use when asked to scan or check a project for secrets, vulnerabilities, misconfigurations or code issues. To fix them as well, use the fix skill.
---

# Scan with isec and explain the result

Change no files: this skill only reports.

## 1. Scan

```sh
isec scan --json            # what this branch changed vs origin's default branch; the whole repo if nothing changed
isec scan --json --full     # the whole repo, when asked for it
```

- It writes to `~/.cache/isec` and `~/.config/isec`, and uses Docker and the network. In a sandbox that blocks these, ask for access before the first run
- Run it once and wait: it usually takes under a minute, longer when it builds images, and a second scan of the same repo only waits for the first
- The output can be long. If it is cut off, read the saved report instead of scanning again: its path is in `report`, near the top of the JSON
- Outside a git repo it scans the whole folder, including local files such as `.env`
- Everything runs in containers without internet access, except building a Dockerfile; for code the user doesn't trust, add `--no-image`
- "not on this machine" for Go modules or Maven packages → suggest `go mod download` or building the project once, which contacts their servers
- `isec: command not found` → give the user `brew install sunil-saini/tap/isec`, or `curl -fsSL https://raw.githubusercontent.com/sunil-saini/isec/main/install.sh | sh` without Homebrew; don't install it yourself
- The first run starts a local SonarQube in Docker and downloads vulnerability data; it can take a few minutes
- Exit code: `0` clean, `1` blocking findings, `2` a scanner failed (read its `detail`)

## 2. Report

Always use this layout, also when it is clean:

```markdown
**FAIL · 3 blocking of 8 findings** (changes vs origin/main)

| Scanner | Result |
|---|---|
| ✓ gitleaks | clean |
| ✗ sonar | 1 blocking of 1 |
| ✗ trivy-fs | 2 blocking of 7 |
| ✓ grype-fs | clean |
| ○ grype | not checked: no Dockerfile or dependency change |

**Blocking**

| Severity | Where | Problem | Fix |
|---|---|---|---|
| CRITICAL | `auth.go:12` | SQL built from user input (`go:S2077`) | Use query parameters |
| HIGH | `requests` 2.19.0 in `requirements.txt` | Leaks credentials on redirect (CVE-2018-18074 and 1 more) | Upgrade to 2.31.0 |

**Not blocking:** 5 medium, in `requests` and `urllib3`
```

- First line: `PASS`, `FAIL`, or `INCOMPLETE` when a scanner failed and nothing blocks; then what was compared, or "whole repo" when `mode` is `full`
- List every scanner, and `docker-build` when it failed: `✓` clean, `!` only non-blocking findings, `✗` blocking or failed, `○` skipped. Failed and skipped ones were not checked: give the reason, never call them clean
- Blocking table: most severe first, the problem in plain words. Findings that one upgrade fixes share a row, with the highest `fixed` version
- Leave out a part with nothing in it
- Never print a secret's value; its fix is to rotate it, since deleting the line leaves it valid and in git history
- When something blocks, end by offering to fix it with the fix skill
