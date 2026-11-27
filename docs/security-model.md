# Security model

## 1. Trust boundaries

CTFKited treats all challenge inputs, archives, binaries, URLs, external-tool output, Python events, recipes, and recovered artifacts as untrusted. Operator configuration is trusted only after schema and semantic validation.

The principal risks are host compromise, filesystem escape, unauthorized network access, resource exhaustion, command injection, evidence corruption, and overstatement of heuristic results.

## 2. Execution modes

### Safe mode

Safe mode is the default. It permits local reads, bounded hashing and parsing, static executable inspection, encoding transforms, flag matching, and examination of already collected artifacts.

It prohibits executing unknown binaries, attaching a debugger to them, active exploitation, and network requests. Web reconnaissance is never safe-mode work because even an ordinary GET changes external state and reveals operator activity.

### Active mode

Active mode permits explicitly authorized network reconnaissance and registered bounded tests. It requires a compiled scope, request budget, deadline, concurrency limit, and per-target rate limit.

The mode does not authorize arbitrary tools or targets. Each operation declares its network behavior and must use the scoped transport or a network-confined execution environment.

### Sandbox mode

Sandbox mode permits approved dynamic local analysis only after a supported isolation adapter passes a capability probe. Required properties are:

- New user, mount, PID, IPC, and network namespaces or an equivalently isolated disposable VM
- Read-only minimal system mounts
- No host home/config/credential mounts
- A bounded temporary workspace
- No network unless an explicit scoped network profile is used
- CPU, memory, file-size, process-count, open-file, and wall-time limits
- Process-group or cgroup termination on cancellation
- No privilege escalation; seccomp where supported

`timeout`, `ulimit`, or `unshare` used alone is not sufficient. If the adapter cannot establish every promised property, execution fails with `sandbox_unavailable`.

## 3. Network scope

Scope files allow exact hostnames, CIDRs, ports, schemes, and path prefixes. Private, loopback, link-local, multicast, and unspecified addresses are rejected unless deliberately allowed for a local challenge.

Every HTTP operation performs:

1. Syntactic URL normalization and rejection of embedded credentials.
2. Scheme, hostname, port, and path checks.
3. DNS resolution and validation of **all** returned IP addresses.
4. Connection-time re-resolution and validation.
5. Dialing of a validated numeric address while retaining the original TLS server name.
6. The same checks for every redirect and discovered resource.

Redirects are capped. Alternate hostname spellings, trailing dots, IPv4-in-IPv6 forms, integer/hex IP forms, and IDNA names are normalized before comparison. DNS changes during a session trigger revalidation, not grandfathering.

External network tools and Python workers cannot inherit unrestricted host networking when strict scope is requested. A Go-level initial URL check is not described as network isolation.

## 4. Filesystem safety

- Canonicalize input paths without following an archive entry outside its destination.
- Create session and temporary directories with `0700`; sensitive files use `0600`.
- Never use an archive entry path directly. Reject absolute paths, `..`, device names, NULs, and symlink/hard-link escapes.
- Enforce compressed input, extracted byte, file count, depth, sparse-file, and per-entry limits.
- Write an extracted file to a temporary name, hash it, then atomically rename it.
- Never execute extracted content or load recovered recipes automatically.
- Do not store mutable session data in the source tree by default.

## 5. Process safety

Subprocesses are invoked with executable and argument arrays, never a shell. Tool names resolve through an approved adapter inventory. Challenge text never becomes a command, environment assignment, or format string.

Each execution has a deadline, output byte cap, working directory, sanitized environment, process-group ownership, and disk-backed stdout/stderr logs. Cancellation terminates the group, waits briefly, then force-kills remaining children. Exit status and truncation are recorded.

## 6. Secrets and logs

Authorization headers, cookies, credentials embedded in URLs, environment secrets, and unrelated file contents are not logged by default. HTTP reports store cookie attribute observations rather than values unless the operator explicitly enables sensitive evidence capture.

Sanitization happens before presentation and persistence. It must not alter source artifacts; evidence hashes remain hashes of original bytes.

## 7. Safety approvals

Approvals are narrow and auditable:

- `--approve-execution` permits the requested sandboxed dynamic operation.
- `--override-limits` permits specific explicit limits above conservative defaults.
- Scope changes require editing or selecting a scope definition.
- Deletion uses an explicit non-interactive confirmation option.

There is no generic force option that disables all policy.

## 8. Result integrity

External output is parsed defensively. A tool's success exit code does not prove its claim. Findings store method, tool version, source hash, offsets or references, and verification state where practical.

Regex flag matches are unverified candidates. Error strings are not confirmed web vulnerabilities. Imported unsafe functions are indicators, not proof of exploitability. A completed recipe is not necessarily a successful exploit.

## 9. Required negative tests

Security tests must cover archive traversal and links, command-injection strings, malformed executables, oversized and sparse inputs, redirect escape, DNS results outside scope, rebinding at connection time, unapproved ports, excessive process output, fork/process exhaustion, failed isolation setup, malformed Python JSONL, and interrupted subprocess cleanup.
