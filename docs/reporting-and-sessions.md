# Reporting and sessions

## 1. Session directory

```text
results/session-ID/
  manifest.json
  summary.json
  summary.txt
  events.jsonl
  findings.json
  flags.json
  logs/
  artifacts/
```

Files are written atomically where possible. JSON uses stable documented schemas and UTF-8. Raw logs are bounded/rotated or paginated; the application never reads an unlimited log into memory.

## 2. Manifest

The manifest records application/analyzer versions, session/task IDs, input path description and hash, platform, execution mode, relevant parameters and limit values, scope/configuration hashes, tool versions, start/end timestamps, completion state, and report schema version.

Sensitive HTTP headers, cookies, credentials, and arbitrary environment variables are excluded.

## 3. Incremental durability

Findings and artifacts are persisted as they occur. Required lifecycle and error events flush promptly to SQLite and JSONL. A lost SSH/TUI connection therefore preserves committed evidence, but V1 does not claim that the analysis process survives a disconnected shell. Documentation recommends `tmux` for long remote sessions.

## 4. Terminal dashboard

The V1 dashboard displays application/session/analyzer, target, mode, current task, elapsed time, measurable completed steps, finding/flag/warning/error counts, processed category metrics, latest important findings, and status.

It refreshes about four times per second, supports terminal resizing and compact layouts, and restores the terminal after signals/errors. Panels provide summary, findings, details, and bounded logs; keyboard navigation includes scrolling, panel switching, return to summary, and cancellation request.

V2 adds workflow stage, multiple task summaries, worker utilization, resource metrics, history, and safe resume controls.

## 5. Session semantics

V1 sessions preserve evidence and history; they do not resume arbitrary computation. V2 resumes only checkpoint-aware operations. Historical comparison is evidence comparison, not automatic challenge-state inference.

Deleting a database session and deleting filesystem evidence are distinct actions with separate confirmation and reporting.
