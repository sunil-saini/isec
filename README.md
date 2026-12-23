<div align="center">

# isec

**Catch security issues locally, fix them with AI agents, push safer code**

One command checks any project folder for leaked secrets, vulnerable dependencies, bugs and risky configuration, while the code is still local and easy to fix.

[![License: GPL-3.0](https://img.shields.io/badge/license-GPL--3.0-2ea043?style=flat-square)](LICENSE) [![Downloads](https://img.shields.io/github/downloads/sunil-saini/isec/total?style=flat-square)](https://github.com/sunil-saini/isec/releases) [![Quality gate](https://sonarqube.us/api/project_badges/measure?project=sunil-saini_isec&metric=alert_status)](https://sonarqube.us/dashboard?id=sunil-saini_isec) [![Coverage](https://sonarqube.us/api/project_badges/measure?project=sunil-saini_isec&metric=coverage)](https://sonarqube.us/dashboard?id=sunil-saini_isec)

![Runs on macOS and Linux](https://img.shields.io/badge/runs_on-macOS_%7C_Linux-57606a?style=flat-square) ![Works with Claude Code, Codex and Antigravity](https://img.shields.io/badge/works_with-Claude_Code_%7C_Codex_%7C_Antigravity-8957e5?style=flat-square)

[What it covers](#what-it-covers) · [Install](#install) · [Upgrade](#upgrade) · [Scan](#scan) · [Fix with AI agents](#fix-with-ai-agents) · [Push hook](#scan-before-every-push) · [SonarQube](#local-sonarqube)

<img src="docs/scan.svg" width="780" alt="isec finds a leaked GitHub token, an empty function and a vulnerable package, then fails the scan">

</div>

<br>

**Built for AI agents:** Claude Code, Codex and Antigravity can fix what the scan finds until it's clean.

| 1. Catch | 2. Fix | 3. Push |
|---|---|---|
| `isec scan` | `/isec:fix` in an AI agent | `git push` |
| One report from every scanner that fits the project | The agent fixes what blocks and scans again | An optional hook stops a push with blocking findings |

> [!IMPORTANT]
> **Scanners have no internet access**, so they can't send out code, findings or package names. Only [building a Dockerfile](#what-it-covers) goes online with the project's files. Scans never change the repo.

## What it covers

| | Languages and files | Scanner |
|---|---|---|
| **Secrets** | any text file, and git history | [gitleaks] |
| **Bugs and code smells** | Go (with test coverage), Java, Kotlin, Python, Jupyter notebooks, JavaScript, TypeScript, PHP, HTML, CSS, XML | [SonarQube] |
| **Vulnerable and malicious dependencies** | Go, Java and Kotlin (Maven, Gradle), Python (pip, Poetry, Pipenv, uv), JavaScript (npm, Yarn, pnpm), PHP, Ruby, Rust, .NET, Swift, Dart, Elixir | [Trivy], [Grype]; [govulncheck] for Go code that is actually called |
| **Risky configuration** | Dockerfile, Kubernetes, Helm, Terraform, CloudFormation, Azure Resource Manager, Ansible | [Trivy] |
| **Unsafe GitHub Actions** | workflows and action definitions | [zizmor] |
| **Docker images** | system packages and the dependencies inside, for each `Dockerfile` | [Trivy], [Grype] |

[gitleaks]: https://github.com/gitleaks/gitleaks
[SonarQube]: https://github.com/SonarSource/sonarqube
[Trivy]: https://github.com/aquasecurity/trivy
[Grype]: https://github.com/anchore/grype
[govulncheck]: https://github.com/golang/vuln
[zizmor]: https://github.com/zizmorcore/zizmor

- **Go:** run `go mod download` before scanning
- **Java:** build once before scanning, so indirect dependencies and compiled classes are checked too
- **Dockerfile:** building one downloads the project's packages, so `isec` won't build if it finds a malicious one; `--no-image` skips building

<details>
<summary><b>Other scanners considered</b></summary>

Tried in December 2026 on a few repos, mostly Go with some Python, Java and React:

| Scanner | Why it was left out |
|---|---|
| [Semgrep](https://github.com/semgrep/semgrep) | mostly repeated Trivy, plus some false positives |
| [gosec](https://github.com/securego/gosec) | almost only noise and false positives on command-line tools |
| [Bandit](https://github.com/PyCQA/bandit) | only minor notes and false positives |
| [TruffleHog](https://github.com/trufflesecurity/trufflehog) | nothing real beyond gitleaks |
| [ZAP](https://github.com/zaproxy/zaproxy) | found real gaps, but needs a running app; worth running separately on web apps |
| [OSV-Scanner](https://github.com/google/osv-scanner) | mostly repeated Trivy and Grype; its default mode sends package names to Google |
| [ShellCheck](https://github.com/koalaman/shellcheck) | mostly quoting and style notes on shell scripts, no security problems |

Not tried, as they cover the same ground:

| Scanner | Overlaps with |
|---|---|
| [Checkov](https://github.com/bridgecrewio/checkov), [KICS](https://github.com/Checkmarx/kics), [kube-linter](https://github.com/stackrox/kube-linter) | Trivy's configuration checks |
| [Hadolint](https://github.com/hadolint/hadolint) | Trivy and SonarQube on Dockerfiles |
| [npm audit](https://github.com/npm/cli), [Retire.js](https://github.com/RetireJS/retire.js), [Snyk](https://github.com/snyk/cli) | Trivy, Grype and govulncheck on dependencies |

</details>

## Install

Needs macOS or Linux with Docker.

```sh
brew install sunil-saini/tap/isec
isec plugin install      # add isec to AI agents
```

Without Homebrew, one command does both:

```sh
curl -fsSL https://raw.githubusercontent.com/sunil-saini/isec/main/install.sh | sh
```

Then start Docker and check the setup with `isec doctor`.

> [!NOTE]
> The first scan takes longer, as it downloads the scanners and their data. Later scans usually finish in under a minute.

## Upgrade

`isec` offers each new release once. To upgrade by hand, run the `curl` command again, or:

```sh
brew update && brew upgrade isec && isec plugin install
```

## Scan

```sh
isec scan                    # what the branch changed; the whole repo if nothing did
isec scan --full             # the whole repo
isec scan --only sonar       # one scanner; --skip leaves one out
isec scan --image app:dev    # scan this image instead of building one
isec scan --all              # also list findings that don't block
isec scan --json             # report as JSON
```

`isec --help` lists every flag. Reports are saved in `~/.cache/isec/reports`.

> [!WARNING]
> Outside a git repo the whole folder is scanned, including local files such as `.env`, and Go tests don't run.

<details>
<summary><b>What a branch scan and a full scan cover</b></summary>

| | `isec scan` | `isec scan --full` |
|---|---|---|
| Code, misconfigurations and GitHub Actions | on lines the branch changed | everywhere |
| Secrets | the branch's commits and uncommitted files | all git history |
| Vulnerable dependencies | everywhere | everywhere |
| Docker images | built when their Dockerfile or dependencies changed | every `Dockerfile`, always built fresh |

</details>

<details>
<summary><b>What blocks, accepting a finding, and exit codes</b></summary>

| Finding | Blocks |
|---|---|
| Secret | always |
| SonarQube issue or hotspot | always |
| Malicious package | always |
| Vulnerability | when HIGH or CRITICAL and a fix exists, unless it is in Go code that is never called |
| Misconfiguration or unsafe GitHub Actions | when HIGH or CRITICAL, except actions not pinned to a commit |

To accept a finding, add it to the scanner's own ignore file in the repo: `.gitleaksignore`, `.trivyignore.yaml`, `.grype.yaml` or `zizmor.yml`.

From `sonar-project.properties`, only `sonar.inclusions` and `sonar.exclusions` are used; `trivy.yaml` is ignored.

**Exit codes:** `0` nothing blocking, `1` blocking findings, `2` a scanner failed or `isec` couldn't run

</details>

## Fix with AI agents

`isec plugin install` asks which agents to set up; `isec plugin install claude codex` picks them directly. Then ask the agent to "fix what isec finds", or run it directly:

| Agent | Only scan and explain | Scan and fix |
|---|---|---|
| Claude Code, Antigravity | `/isec:scan` | `/isec:fix` |
| Codex | `$isec:scan` | `$isec:fix` |

It asks before accepting a finding or a major upgrade, and leaves changes uncommitted. Other agents and scripts can use `isec scan --json`.

## Scan before every push

```sh
isec hook install       # in the repo to protect
isec hook uninstall
```

Blocking findings stop the push; `git push --no-verify` skips the scan once. Run `isec scan` once first, so the first push doesn't wait for downloads.

<details>
<summary><b>How the hook behaves</b></summary>

- If a scan can't run, such as when Docker is stopped, it warns and the push goes through
- It scans the working folder, so uncommitted changes count too
- An existing pre-push hook is never changed; `isec` prints the line to add to it

</details>

## Local SonarQube

One server at `http://localhost:19731` serves every repo. `isec` starts and upgrades it when needed, keeping its analyses.

<details>
<summary><b>Commands, sign-in and rules</b></summary>

```sh
isec sonar up | down | status | open
isec sonar purge        # delete the server and every analysis
```

- **Sign in** as `admin`; the password is in `~/.config/isec/sonar/admin-password`
- **Rules**: `isec` turns on the full "Sonar way comprehensive" set, unless another default profile is chosen
- **Going back** to an older `isec` needs `isec sonar purge` first, if its SonarQube version is older too

</details>

## Uninstall

```sh
isec sonar purge                 # SonarQube and its data
isec plugin uninstall            # isec, from every agent
brew uninstall --zap isec        # the command, its settings and cache
```

Without Homebrew, replace the last step with `rm -rf ~/.local/bin/isec ~/.config/isec ~/.cache/isec`.

## Report a problem

Open an [issue](https://github.com/sunil-saini/isec/issues) with what happened and the output of `isec version` and `isec doctor`.

## License

[GPL-3.0](LICENSE)
