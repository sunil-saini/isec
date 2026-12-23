# Developing isec

| | |
|---|---|
| **Language** | Go, standard library only |
| **Needs** | Go and Docker |
| **Start reading at** | `internal/cli/cli.go`, which describes the order of a scan |
| **Before a commit** | `make fmt vet test` passes and `go run . scan --full` is clean |

## Commands

```sh
make install             # build this clone into ~/.local/bin
make fmt vet test        # format, vet and unit tests
go run . scan --full     # isec on itself
```

To try skill changes from this clone in Claude Code:

```sh
isec plugin uninstall claude
ISEC_PLUGIN_SOURCE=$PWD isec plugin install claude
```

## Rules

> [!IMPORTANT]
> Never report clean when a scan didn't happen. A scanner that can't read its input has failed.

- **No dependencies:** nothing in `go.mod` beyond the Go version
- **Scans change nothing:** reports and caches go to `~/.cache/isec`, settings to `~/.config/isec`
- **Tests run offline:** fake Docker and other programs through `execx.Run`
- **Pinned versions:** scanners, SonarQube and Postgres are all in `internal/tools/tools.go`, images with their digest
- **A repo or a network, never both:** whatever reads a repo runs in a container without internet access, and data updates run without the repo
- **Scanned repos are untrusted:** their config must not redirect a scanner, and their text goes through `findings.Clean` before printing
- **Keep the `.claude-plugin` name:** Claude Code, Codex and Antigravity all look for it
- **Commit titles** start with `feat:`, `fix:`, `docs:` or `chore:`

## Release

From an up-to-date `main` with no local changes:

```sh
./release.sh             # asks for patch, minor or major
./release.sh publish     # retry, when the tag was pushed but publishing failed
```

1. Runs the tests, `isec` on itself and a trial build
2. Asks before publishing
3. Sets the plugin version, then tags and pushes `main`
4. Publishes the GitHub release and the Homebrew cask
