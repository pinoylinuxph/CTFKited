# Testing strategy

## 1. Test layers

### Unit

Cover configuration merging/validation, classifier decisions, encoding scoring, flag matching/deduplication, event validation/coalescing, scope normalization and matching, result validation, migration helpers, report schemas, process output caps, and recipe DAG validation.

### Integration

Build and invoke the real CLI against temporary XDG directories and SQLite databases. Test each analyzer with local fixtures, plain/JSONL output, persistence, report generation, cancellation, mocked tool adapters, local HTTP/TLS servers, and Python protocol workers.

### Security

Exercise the negative cases in [Security model](security-model.md). Tests never use public targets. Privileged isolation tests are separately tagged and skipped with an explicit reason when capabilities are unavailable.

### Performance

Benchmark large-file streaming, string extraction, event storms, SQLite batching, bounded queues, recursive deduplication, worker pools, process cancellation, and TUI model update/render cost. Record actual environment and measurements; do not publish invented targets.

## 2. Required fixtures

- Plain and multi-layer encoded strings with known transformations
- Small images with controlled metadata and appended harmless archive
- ZIP/TAR samples containing traversal, symlink, compression-ratio, and file-count cases
- Minimal PCAP/PCAPNG with HTTP and DNS observations
- ELF fixtures with known mitigation combinations and symbols
- Minimal PE/Mach-O parsing fixtures where licensing permits
- Purpose-built harmless vulnerable local program for sandbox tests
- Local HTTP target with redirects, forms, comments, cookies, source maps, and scope escapes
- Known candidate flags and regex edge cases
- Truncated/corrupt files and malformed JSONL streams

Fixtures include expected observations, not only expected success.

## 3. CI gates

V1 gate:

```text
gofmt check
go vet ./...
go test ./...
go test -race ./...
static analysis
CLI integration suite
security suite (unprivileged)
documentation link/schema checks
```

V2 adds Python syntax/unit/lock validation, Go/Python protocol compatibility, workflow/recursive tests, and controlled exploitation tests against local fixtures.

Root or special kernel features are not required for ordinary tests. Privileged sandbox tests report skipped/unsupported separately from passed.

## 4. Test evidence

Release verification records exact toolchain, OS/architecture, commands, pass/fail/skip counts, external-tool versions, and known untested platform-specific behavior. Compilation alone is not evidence that an analyzer, TUI, sandbox, or exploitation recipe works.
