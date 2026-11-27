# Python worker protocol

## 1. Boundary

Python workers are optional, short-lived specialized processes launched and controlled by Go. They receive one versioned JSON request on stdin, emit JSONL protocol events on stdout, and write diagnostics only to stderr.

Workers never open SQLite, independently expand scope, or start unregistered targets/tools.

## 2. Request

```json
{
  "schema_version": 1,
  "request_id": "01J...",
  "engine": "angr",
  "operation": "inspect",
  "input": {"artifact_path": "/workspace/input/challenge.elf"},
  "limits": {
    "timeout_seconds": 120,
    "memory_mb": 2048,
    "max_events": 10000,
    "max_message_bytes": 1048576
  },
  "capabilities": {"network": false}
}
```

Paths point only into sandbox-mounted input/output directories. Go validates request fields and operation support before launch.

## 3. Events

```json
{"schema_version":1,"sequence":1,"type":"started","request_id":"01J...","analyzer_id":"reverse-angr","payload":{}}
{"schema_version":1,"sequence":2,"type":"finding","request_id":"01J...","analyzer_id":"reverse-angr","payload":{"type":"candidate_validation_path","confidence":"medium","address":"0x401250"}}
{"schema_version":1,"sequence":3,"type":"completed","request_id":"01J...","analyzer_id":"reverse-angr","payload":{"status":"partial"}}
```

Go requires matching request ID, supported version, strictly increasing sequence, known event type, bounded line/message size, valid UTF-8/JSON, and exactly one terminal event. Unknown fields may be retained for forward diagnostics but never silently change policy.

## 4. Lifecycle and failure

Go launches the worker in the configured sandbox/limits, closes stdin after the request, concurrently drains bounded stdout/stderr, validates each line, and translates accepted events into internal events. Malformed or excessive output terminates the worker and produces a protocol error without crashing the application.

On cancellation, Go sends process-group termination, waits a short grace period, force-kills remaining processes, and persists partial accepted findings. Worker exit code, backend version, stderr log path, and terminal protocol status are recorded.

## 5. Capability discovery

Every backend supports a side-effect-free `capabilities` operation returning protocol version, backend/library versions, operations, supported formats/architectures, and limit support. Availability is not inferred solely from import success.

## 6. Testing

Protocol tests cover valid streams, unknown versions/types, wrong request IDs, duplicate/out-of-order sequences, oversized lines, invalid UTF-8/JSON, stdout diagnostics, missing/multiple terminal events, stderr flooding, timeout, cancellation, crash, and attempts to access the database path.
