---
name: fix
description: Fix the security and quality issues isec finds in the current project (gitleaks, SonarQube, Trivy, Grype, zizmor, govulncheck), scanning again until it is clean. Use before raising a PR, or when asked to fix secret, vulnerability, misconfiguration or SonarQube findings. To only look, use the scan skill.
---

# Fix what isec finds

`isec scan` runs every scanner that applies and changes nothing. This skill runs it, then fixes: scan, fix the blocking findings, scan again until the result is clean.

## 1. Scan

```sh
isec scan --json            # what this branch changed vs origin's default branch; the whole repo if nothing changed
isec scan --json --full     # the whole repo, when asked to clean it up
```

- It writes to `~/.cache/isec` and `~/.config/isec`, and uses Docker and the network. In a sandbox that blocks these, ask for access before the first run
- Run it once and wait: it usually takes under a minute, longer when it builds images, and a second scan of the same repo only waits for the first
- The output can be long. If it is cut off, read the saved report instead of scanning again: its path is in `report`, near the top of the JSON
- Outside a git repo it scans the whole folder; a secret in a local file such as `.env` is then reported, so ask the user whether it belongs there
- Everything runs in containers without internet access, except building a Dockerfile; for code the user doesn't trust, add `--no-image`
- "not on this machine" for Go modules or Maven packages → suggest `go mod download` or building the project once, which contacts their servers
- `isec: command not found` → give the user `brew install sunil-saini/tap/isec`, or `curl -fsSL https://raw.githubusercontent.com/sunil-saini/isec/main/install.sh | sh` without Homebrew; don't install it yourself
- A scanner shows `skipped` with "not installed" → mention `isec doctor` and its install hint; never install tools without asking
- Exit code: `0` clean, `1` blocking findings, `2` a scanner failed (read its `detail`)
- The first run starts a local SonarQube in Docker; it can take a few minutes

Each finding has `category`, `severity`, `tool`, `rule`, `message`, `file`/`line` or `package`/`version`/`fixed`/`target`, and `blocking`. A problem found by several tools or in several places is listed once, with all of them in `tool` and `target`; `image from <Dockerfile>` is an image isec built. Work on `blocking: true` first; mention the others only in the summary.

## 2. Fix, by category

**secret**
- Never "fix" a secret by deleting the line alone: it stays valid and in git history
- Leave it as it is, go on with the other findings, and tell the user in the report: which file/commit, that the secret must be rotated, and where it should live instead (SSM, a k8s Secret, an env var)
- Only if it is new and uncommitted, move it out of the file as the user directs
- A false positive goes in `.gitleaksignore` (fingerprint), only after the user confirms

**code** (SonarQube issue)
- Fix the rule's actual concern; keep behaviour identical
- Cognitive complexity: extract helpers with clear names, don't just move code around
- Duplicated literals: a constant in the same package
- Follow the repo's own conventions and its CLAUDE.md / AGENTS.md
- Run the repo's build and tests after the batch

**hotspot** (SonarQube security hotspot)
- Review it; fix it when it's a real risk
- When it is safe as written, say why; the user marks it Safe in the local SonarQube UI

**vuln** (dependency or image)
- `malicious: true`: the package itself is an attack. Stop and tell the user first: remove it or go back to a version from before the attack, and if it was ever installed, treat the secrets on that machine as stolen
- Go module: `go get <module>@<fixed>`, `go mod tidy`, then build and test; with several findings on one module, take the highest `fixed`
- Package `stdlib` in an image: the binary was built with an old Go. Raise `toolchain` in `go.mod` (or the Go base image in the Dockerfile) to the fixed version, and rebuild the binary before scanning again, for the same platform as the old one (`go version -m <binary>` shows its `GOOS` and `GOARCH`)
- Python: bump the pin in the requirements / pyproject file to the fixed version
- Image OS package: upgrade the packages in the Dockerfile (`apk upgrade --no-cache`, or `apt-get update && apt-get upgrade -y`) and rebuild. A newer base image tag alone often ships outdated packages of its own
- Ask before a major-version bump
- No fixed version in the distro yet → propose an entry in `.trivyignore.yaml` (with `expired_at` and `statement`) and `.grype.yaml`, and add it only after the user agrees
- `[not called]` in the message: govulncheck found no call to the vulnerable code; it doesn't block, mention it

**misconfig** (Dockerfile, Terraform, Kubernetes, GitHub Actions)
- Fix the resource as the rule asks
- `template-injection` in a workflow: pass the value through `env:` and use it as `"$NAME"` in the script. Start with values outsiders write, such as comments, titles and branch names
- `dangerous-triggers`: don't just change the trigger, which can break the workflow; explain who can start it and what secrets it has, and ask
- A false positive in a workflow: propose a `# zizmor: ignore[<rule>]` comment on the line, and add it only after the user agrees
- When the setting is intentional, explain and propose an ignore with its reason; add it only after the user agrees

## 3. Re-run

- Re-run the same mode after each batch of fixes
- After changing an image, also check that it still starts; a scan doesn't run it
- `--only sonar,trivy-fs` (scanner names) keeps the loop fast; finish with one full run of the same mode
- Stop when it is clean, or when only findings needing the user's decision remain

## 4. Report

- A short table: fixed · left (and why) · needs the user's decision
- Leave the changes uncommitted unless the user asks
