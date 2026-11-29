# CTFKited

CTFKited is a Linux-native command-line toolkit for evidence-driven CTF analysis and controlled automation. The repository currently implements its early Go foundation—CLI help/version behavior, XDG configuration loading, and structured CLI errors—while the analyzers and most product capabilities remain planned.

The name comes from the gaming verb *kite*: keeping a melee opponent out of reach while controlling the encounter. *Kited* expresses the completed outcome—CTF challenges methodically outmaneuvered and taken down.

The design covers five challenge categories:

- Digital forensics
- Web reconnaissance and authorized testing
- Cryptography
- Reverse engineering
- Pwn / binary exploitation reconnaissance

The project is deliberately Go-first. Go owns the CLI, terminal UI, orchestration, persistence, scope enforcement, process management, reporting, and analyzers that are practical with the standard library. Optional Python workers are reserved for specialized V2 integrations such as angr, PyGhidra, and pwntools.

## Documentation map

Start with [the documentation index](docs/index.md). The shortest useful reading paths are:

- Product and scope: [Product requirements](docs/product-requirements.md)
- Safety boundaries: [Security model](docs/security-model.md)
- Build sequence: [Implementation plan](docs/implementation-plan.md)
- Definition of done: [Acceptance and traceability](docs/acceptance-criteria.md)

Reference documents:

- [CLI reference](docs/cli-reference.md)
- [Configuration](docs/configuration.md)
- [Database and persistence](docs/database.md)
- [Event and result contracts](docs/event-model.md)
- [Analyzer specifications](docs/analyzers.md)
- [Analyzer development](docs/analyzer-development.md)
- [Reporting and sessions](docs/reporting-and-sessions.md)
- [Dependency management](docs/dependency-management.md)
- [Workflow engine](docs/workflows.md)
- [Python worker protocol](docs/python-protocol.md)
- [Testing strategy](docs/testing.md)
- [Installation and distribution target](docs/installation.md)

## Planned delivery

Milestone 1 delivers a useful standalone CLI with five native analyzers, live terminal reporting, SQLite persistence, scoped networking, dependency diagnostics, centralized flag candidate detection, and reproducible reports.

Milestone 2 extends the same architecture with typed workflows, recursive artifact analysis, bounded concurrency, optional specialized Python workers, checkpointed workflow state, authorized active web testing, and registered exploitation recipes.

Milestone 2 must extend Milestone 1. It must not replace working analyzers or move application ownership into Python.

## Non-goals

CTFKited is not intended to provide:

- A web interface or permanent service
- AI agents, LLM integrations, or ARTEX
- Automatic flag submission
- Unscoped attacks or public-target testing
- Host execution of unknown challenge binaries
- Claims that heuristics prove vulnerabilities or challenge completion

## Documentation status

The documents use the words **must**, **should**, and **may** in their RFC-style meanings. Requirements marked `V1-*` apply to Milestone 1; requirements marked `V2-*` apply to Milestone 2. Any future implementation should update the traceability table with source and test references before claiming a requirement is complete.

## Local quality checks

The supported Go toolchain is `go1.27.4`. Run `make help` to list the local targets. The normal offline baseline is:

```sh
make check
```

`make check` checks formatting, runs `go vet`, runs the ordinary Go test suite, and verifies module tidiness without downloading modules or a replacement Go toolchain. It does not run race detection or vulnerability scanning. Run `make test-race` explicitly when race coverage is needed.

The approved vulnerability scanner is `govulncheck@v1.10.0`. `make tools` downloads it into the ignored `.tools/bin` directory, and `make vulncheck` may query the Go vulnerability database. Both operations require explicit authorization; an unavailable or stale scanner database is not a clean result.

## Continuous integration

GitHub Actions is the selected CI provider. The workflow runs on pull requests, pushes to `main`, and manual dispatches using GitHub-hosted `ubuntu-24.04` with Go `1.27.4`.

CI explicitly resolves the Go module graph, including tidy-only test dependencies, with `go mod tidy -diff`, verifies it, and then runs `make check` and `make test-race`. The repository's quality targets remain offline after dependency resolution. CI has read-only repository permissions and does not install vulnerability scanners, query the vulnerability database, run challenge targets, publish artifacts, deploy, or use secrets.
