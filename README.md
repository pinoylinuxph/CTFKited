# CTFKited

CTFKited is a planned Linux-native, command-line toolkit for evidence-driven CTF analysis and controlled automation. This repository currently contains the engineering specification. It does **not** yet contain a working CTFKited binary.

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
