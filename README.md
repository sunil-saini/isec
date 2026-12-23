<div align="center">

# isec

**Catch security issues locally, fix them with AI agents, push safer code**

One command checks any project folder for leaked secrets, vulnerable dependencies, bugs and risky configuration, while the code is still local and easy to fix.

[![License: GPL-3.0](https://img.shields.io/badge/license-GPL--3.0-2ea043?style=flat-square)](LICENSE) [![Downloads](https://img.shields.io/github/downloads/sunil-saini/isec/total?style=flat-square)](https://github.com/sunil-saini/isec/releases)

![Runs on macOS and Linux](https://img.shields.io/badge/runs_on-macOS_%7C_Linux-57606a?style=flat-square) ![Works with Claude Code, Codex and Antigravity](https://img.shields.io/badge/works_with-Claude_Code_%7C_Codex_%7C_Antigravity-8957e5?style=flat-square)

[What it covers](#what-it-covers) · [Install](#install) · [Upgrade](#upgrade) · [Scan](#scan) · [Fix with AI agents](#fix-with-ai-agents) · [Push hook](#scan-before-every-push) · [Scanners](#scanners) · [SonarQube](#local-sonarqube)

<img src="docs/scan.svg" width="780" alt="isec finds a leaked GitHub token, an empty function and a vulnerable package, then fails the scan">

</div>

<br>

**Built for AI agents:** Claude Code, Codex and Antigravity can fix what the scan finds, then scan again until it's clean.

| 1. Catch | 2. Fix | 3. Push |
|---|---|---|
| `isec scan` | `/isec:fix` in an AI agent | `git push` |
| Runs every scanner that fits the project and prints one report | The agent fixes the blocking findings and scans again until clean | An optional hook scans first and stops a push with blocking findings |

> [!IMPORTANT]
> **No scanner can send anything out.** Whatever reads the repo runs in a container without internet access, so code, findings and even package names can't leak. Scans only report and never change the repo. The one step with internet access is [building a Dockerfile](#scanners).

## What it covers

| | Languages and files |
|---|---|
| **Secrets** | any text file, and git history |
| **Bugs and code smells** | Go, Java, Kotlin, Python, Jupyter notebooks, JavaScript, TypeScript, PHP, HTML, CSS, XML |
| **Vulnerable dependencies** | Go, Java and Kotlin (Maven, Gradle), Python (pip, Poetry, Pipenv, uv), JavaScript (npm, Yarn, pnpm), PHP, Ruby, Rust, .NET, Swift, Dart, Elixir |
| **Risky configuration** | Dockerfile, Kubernetes, Helm, Terraform, CloudFormation, Azure Resource Manager, Ansible |
| **Docker images** | system packages and the dependencies inside |

Dependencies are read from the lockfile, or from `go.mod`, `requirements.txt` and `pom.xml`. Build Java projects once before scanning: indirect Maven dependencies are read only from `~/.m2`, and SonarQube finds more with compiled classes. Go modules must be downloaded too (`go mod download`).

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
> The first scan may take some time, as it downloads the scanners and their data. Later scans usually finish in under a minute.

## Upgrade

`isec` checks for a new release once a day and offers to install it, once per release. To upgrade by hand, run the `curl` command again, or:

```sh
brew update && brew upgrade isec && isec plugin install
```

The next scan moves the local SonarQube to its new version when needed, keeping its analyses.

## Scan

```sh
isec scan                    # what the branch changed; the whole repo if nothing did
isec scan --full             # the whole repo
isec scan --only sonar       # one scanner; --skip leaves one out
isec scan --image app:dev    # scan this image instead of building one
isec scan --all              # also list findings that don't block
isec scan --json             # report as JSON
```

> [!NOTE]
> `isec` is short for `isec scan`; `isec --help` lists every flag. Reports are saved in `~/.cache/isec/reports`.

> [!WARNING]
> Outside a git repo the whole folder is scanned, including local files such as `.env`, and Go tests don't run.

<details>
<summary><b>What a branch scan and a full scan cover</b></summary>

| | `isec scan` | `isec scan --full` |
|---|---|---|
| Code and misconfigurations | on lines the branch changed | everywhere |
| Secrets | the branch's commits and uncommitted files | all git history |
| Vulnerable dependencies | everywhere | everywhere |
| Docker images | built when their Dockerfile or dependencies changed | every `Dockerfile`, always built fresh |

</details>

<details>
<summary><b>Exit codes</b></summary>

| Exit code | Meaning |
|---|---|
| `0` | nothing blocking |
| `1` | blocking findings |
| `2` | a scanner failed, or `isec` couldn't run |

</details>

## Fix with AI agents

`isec plugin install` asks which agents to set up; `isec plugin install claude codex` picks them directly. Then ask the agent to "fix what isec finds", or run it directly:

| Agent | Only scan and explain | Scan and fix |
|---|---|---|
| Claude Code, Antigravity | `/isec:scan` | `/isec:fix` |
| Codex | `$isec:scan` | `$isec:fix` |

It asks before accepting a finding or making a major version upgrade, and leaves the changes uncommitted for review. Other agents and scripts can use `isec scan --json` and its exit codes.

## Scan before every push

```sh
isec hook install       # in the repo to protect
isec hook uninstall
```

Blocking findings stop the push; `git push --no-verify` skips the scan once. Run `isec scan` once first, so the first push doesn't wait for the downloads.

<details>
<summary><b>How the hook behaves</b></summary>

- If a scan can't run, for example because Docker is stopped, it shows a warning and the push goes through
- It scans the working folder, so uncommitted changes count too
- An existing pre-push hook is never changed; `isec` prints the line to add to it

</details>

## Scanners

| Scanner | Runs on | Finds |
|---|---|---|
| gitleaks | every repo | secrets in files and commits |
| SonarQube | every repo | bugs, code smells and security hotspots; test coverage for Go |
| Trivy | every repo | vulnerable dependencies and risky configuration |
| Grype | every repo | malicious packages and vulnerable dependencies |
| govulncheck | Go repos | vulnerable Go code that is actually called |
| Trivy and Grype | each `Dockerfile` in the repo | vulnerable packages in the built image |

Vulnerability data is downloaded first, in full and without the repo, so no one can tell which packages it uses. Go tests run without internet access too.

> [!WARNING]
> Building a `Dockerfile` needs internet access, as it installs the project's packages. `isec` doesn't build when it finds a malicious package; `--no-image` skips building altogether.

<details>
<summary><b>What blocks, and how to accept a finding</b></summary>

| Finding | Blocks |
|---|---|
| Secret | always |
| SonarQube issue or hotspot | always |
| Malicious package | always |
| Vulnerability | when HIGH or CRITICAL and a fix exists, unless it is in Go code that is never called |
| Misconfiguration | when HIGH or CRITICAL |

To accept a finding, add it to the scanner's own ignore file in the repo: `.gitleaksignore`, `.trivyignore.yaml` or `.grype.yaml`. A repo's `trivy.yaml` and `sonar-project.properties` are not used, as they could redirect a scan.

</details>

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

Not tried, as they cover the same ground:

| Scanner | Overlaps with |
|---|---|
| [Checkov](https://github.com/bridgecrewio/checkov), [KICS](https://github.com/Checkmarx/kics), [kube-linter](https://github.com/stackrox/kube-linter) | Trivy's configuration checks |
| [Hadolint](https://github.com/hadolint/hadolint) | Trivy and SonarQube on Dockerfiles |
| [npm audit](https://github.com/npm/cli), [Retire.js](https://github.com/RetireJS/retire.js), [Snyk](https://github.com/snyk/cli) | Trivy, Grype and govulncheck on dependencies |

</details>

## Local SonarQube

One server at `http://localhost:19731` serves every repo. `isec` starts it when needed.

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
