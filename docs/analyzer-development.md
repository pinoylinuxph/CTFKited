# Analyzer development

## 1. Adding an analyzer or operation

1. Define a unique stable ID and semantic version.
2. Declare input types, execution modes, required/optional capabilities, and configuration schema.
3. Implement side-effect-free validation.
4. Implement bounded analysis with `context.Context`.
5. Emit processed events and standardized results.
6. Use application-provided artifact, tool, scope, and flag services.
7. Add unit, integration, malformed-input, cancellation, and limit tests.
8. Document evidence semantics and known limitations.

Analyzers do not open SQLite, parse global CLI flags, print directly, create unrestricted HTTP clients, or invoke `exec.Command` directly. They use injected Go-owned services.

## 2. Quality rules

- Prefer streaming readers over `os.ReadFile` for unbounded inputs.
- Never infer a format from filename extension alone.
- Preserve valid partial evidence when optional stages fail.
- Record method and source for every finding.
- Mark heuristics as heuristics and provide a validation next step.
- Keep raw subprocess output in disk logs; parse only bounded content.
- Make deterministic operations independently testable.

## 3. External tool adapters

An adapter defines executable discovery, supported version range, argument construction, sanitized environment, output parser, timeout/output limits, and failure mapping. Arguments are arrays. Tool output is untrusted and version-sensitive.

Adapters may enhance an analyzer but should not duplicate native capabilities unless the alternative is clearly documented and tested.

## 4. Fixtures

Fixtures are harmless, reproducible, and small. Generated fixtures include their source generator and expected observations. Never commit live credentials, proprietary challenge data, malware, or weaponized public-target tests.
