# CLI reference

This is the required command contract for the future implementation. Help output must accurately reflect implemented behavior; commands not yet implemented must not be advertised as working.

## Global options

| Option | Meaning |
|---|---|
| `--config FILE` | Explicit TOML configuration |
| `--session ID` | Select or name a session where applicable |
| `--timeout DURATION` | Wall-time budget |
| `--output-mode auto|tui|plain|jsonl` | Presentation mode |
| `--output-dir DIR` | Session-results root |
| `--verbose` | Additional operational detail |
| `--quiet` | Accepted error events and the terminal lifecycle status only |
| `--dry-run` | Validate and describe operations without performing them |

`--output-mode` governs commands that emit an operational event stream, including analysis/workflow commands and applicable controlled-administration commands. `auto` uses the TUI only when stdin/stdout and terminal capabilities are suitable; otherwise it streams plain output. An explicitly selected `tui` fails with an actionable error before side effects when a compatible TTY or dashboard is unavailable. JSONL never contains ANSI sequences or human summaries on stdout.

Bounded inspection, session-query, and report commands retain their documented command-specific output. `doctor --json` and `report --format json` emit bounded JSON documents, not JSONL. A command rejects an explicitly selected mode it does not support and rejects conflicting explicit output options during validation; the inherited default `auto` value does not conflict with a command-specific format flag.

`--quiet` and `--verbose` are mutually exclusive. Quiet presentation retains every accepted `error` event and the single terminal lifecycle event; it does not filter mandatory durable evidence. Verbose output remains bounded and sanitized.

## V1 commands

```text
ctfkited version
ctfkited doctor [--json]
ctfkited setup --profile core|forensic|web|crypto|reverse|pwn|all [--yes]
ctfkited forensic FILE [--mode safe]
ctfkited web URL --mode active --scope FILE [--max-requests N] [--concurrency N]
ctfkited crypto FILE [--all-candidates]
ctfkited crypto --text TEXT [--all-candidates]
ctfkited reverse BINARY [--mode safe]
ctfkited pwn ELF [--mode safe]
ctfkited auto FILE
ctfkited flags --session ID
ctfkited session list
ctfkited session show ID
ctfkited session delete ID [--yes]
ctfkited report ID [--format text|json]
ctfkited config show
ctfkited config validate [FILE]
```

Relevant commands additionally expose `--approve-execution` and `--override-limits`. Overrides change named limits only; they never disable scope or sandbox policy.

## V2 commands

```text
ctfkited solve FILE --recipe NAME --depth N --workers N
ctfkited reverse BINARY --deep
ctfkited pwn BINARY --deep
ctfkited pwn analyze BINARY --engine pwntools --mode sandbox --approve-execution
ctfkited exploit list
ctfkited exploit run --recipe NAME --target URL --scope FILE --approve-execution
ctfkited session inspect ID
ctfkited session events ID [--after SEQUENCE] [--limit N]
ctfkited session artifacts ID
ctfkited session resume ID
```

Resume refuses non-checkpointed analyzers and side-effecting operations lacking renewed approval.

## Dry-run contract

Dry-run prints normalized target/input, analyzer or recipe, mode, planned operations, optional tools, limits, sandbox profile, scope restrictions, and expected side effects. It performs no network requests, unknown executable launches, package installation, extraction, or ordinary analysis database mutation.

## Exit codes

| Code | Meaning |
|---:|---|
| 0 | Completed successfully |
| 1 | Internal, persistence, or unclassified failure |
| 2 | Invalid or unsupported input/usage |
| 3 | Required dependency unavailable |
| 4 | Scope or policy violation |
| 5 | Secure sandbox unavailable |
| 124 | Timeout |
| 130 | Cancelled/interrupted |

Partial analysis returns a nonzero code only when the requested primary capability failed; optional enhancement warnings alone may return zero while the report status remains explicit.
