# CTFKited engineering documentation

This documentation defines CTFKited's public engineering specification: bounded components, contracts, safety invariants, implementation phases, and verifiable acceptance criteria.

## Authority and status

Public documentation authority is:

1. [Product requirements](product-requirements.md) and the [security model](security-model.md) define product and safety requirements.
2. Contract documents define interfaces and persistent formats.
3. The [implementation plan](implementation-plan.md) orders the work without weakening requirements.
4. [Acceptance and traceability](acceptance-criteria.md) defines qualification expectations.

The repository is presently in the **documentation/design** state. Examples are proposed interfaces and formats unless a later implementation links them to source and tests.

## Reading guide

### Before writing code

Read, in order:

1. [Product requirements](product-requirements.md)
2. [Security model](security-model.md)
3. [CLI reference](cli-reference.md)
4. [Configuration](configuration.md)
5. [Event and result contracts](event-model.md)
6. [Database and persistence](database.md)
7. [Implementation plan](implementation-plan.md)
8. [Acceptance and traceability](acceptance-criteria.md)

### When implementing an analyzer

Read [Analyzer specifications](analyzers.md), [Analyzer development](analyzer-development.md), [Event and result contracts](event-model.md), and the input-specific portions of [Security model](security-model.md).

### When implementing V2

Complete the V1 gate first. Then read [Workflow engine](workflows.md), [Python worker protocol](python-protocol.md), and the V2 sections in [Database and persistence](database.md) and [Testing strategy](testing.md).

## Core invariants

- Go owns application state, policy, persistence, and orchestration.
- SQLite is the sole application database; Python never opens it.
- Unknown executables never run on the host.
- Network activity requires explicit scope and is revalidated at every connection boundary.
- Findings remain distinguishable from hypotheses, observations, and unverified flag candidates.
- Important evidence is persisted incrementally and does not depend on the TUI.
- Queues, output, recursion, concurrency, requests, files, time, and disk usage are bounded.
- Flag submission is always manual.

## Definition of documentation complete

The documentation is useful for implementation when a developer can answer all of these without inventing policy:

- Which component owns a behavior?
- Which execution mode permits it?
- What is persisted, when, and in what form?
- How is scope checked and where can a tool bypass it?
- What events and results must an analyzer produce?
- Which limits stop unbounded work?
- Which test proves the behavior?
- Is the feature V1, V2, optional, or explicitly out of scope?
