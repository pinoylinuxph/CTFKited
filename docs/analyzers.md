# Analyzer specifications

## 1. Shared behavior

All analyzers validate inputs before creating side effects, honor context cancellation, stream processed events, use centralized flag detection, preserve provenance, and return partial results when optional enhancements fail.

Native analysis always runs before optional external tools. External output is additive evidence, not the sole implementation.

## 2. Forensics (`ctfkited forensic FILE`)

### V1 minimum

- Regular-file validation, metadata, size, permissions, modification time
- Streaming SHA-256
- Content-based identification and magic/header bytes
- Bounded printable-string extraction
- Embedded signature observations with offsets
- Archive identification without automatic unbounded extraction
- Configured flag candidate search
- Structured artifact and report records

Optional adapters: `file`, `strings`, `exiftool`, `binwalk`, `xxd`, `7z`, `tshark`, and `pdfinfo`. Reports state exactly which adapters contributed evidence.

For PCAP/PCAPNG, identify format and metadata natively where practical. With `tshark`, add packet count, protocol hierarchy, TCP stream inventory, HTTP request summary, DNS summary, interesting objects, and decoded candidate search. Without it, emit a reduced-capability warning.

V1 never executes or recursively extracts recovered content. Extraction adapters enforce destination containment, entry/file/byte limits, and timeouts.

### V2 extensions

Bounded recursive extraction, safe carving, HTTP object recovery, TCP stream reconstruction, DNS payload inspection, child classification, and cross-artifact correlation.

## 3. Web (`ctfkited web URL --mode active --scope FILE`)

### V1 minimum

- Scoped native Go HTTP transport
- Status and response-header inspection
- Redirect-chain validation and recording
- Cookie attribute observations without unnecessary value logging
- Security-header observations
- HTML comments, links, forms, named parameters, JavaScript resources
- `robots.txt`, `sitemap.xml`, and referenced source-map discovery
- Bounded same-scope endpoint inventory
- Body flag candidate search

Missing security headers are hardening observations, not vulnerabilities. V1 does not launch SQLmap, aggressive scanners, unrestricted brute force, or exploit payloads.

### V2 extensions

Scoped crawling, JavaScript endpoint extraction, response comparison, reflected-input indicators, configuration checks, per-target rate limits, and registered active profiles. Findings explicitly distinguish indicator, potential vulnerability, reproducibly verified vulnerability, and exploit executed.

## 4. Cryptography (`ctfkited crypto FILE` / `--text`)

### V1 minimum

Native decoding/detection for Base64, Base64URL, Base32, hex, binary ASCII, URL encoding, ROT13, Caesar shifts, Atbash, Morse, reversal, and single-byte XOR candidates.

Candidate ranking considers syntax, padding, printable ratio, control characters, language plausibility, known file signatures, and configured flag matches. Each output records its transformation and score evidence. Alphabet membership alone is insufficient.

Output and candidate counts are bounded. V1 performs one transformation stage and never claims to break strong encryption without a key or weakness.

### V2 extensions

Budgeted multi-stage search, transformation-chain provenance, frequency/substitution heuristics, XOR ranking, signature detection after decoding, candidate deduplication, and exponential-growth prevention.

## 5. Reverse engineering (`ctfkited reverse BINARY`)

### V1 minimum

Use Go executable packages for ELF, PE, and Mach-O where supported. Report format, architecture, bitness, endianness, entry point, sections, program headers where applicable, imported libraries, imported/available symbols, debug indicators, noteworthy strings, and flag candidates.

Optional `readelf`, `objdump`, and `nm` adapters may add evidence. Output must call disassembly disassembly—not decompilation. Safe mode is static only.

### V2 extensions

Optional angr and PyGhidra/Ghidra workers for bounded path exploration, function/cross-reference discovery, call graphs, and decompilation assistance. Deep analysis begins with native triage and runs only when justified and available.

## 6. Pwn (`ctfkited pwn ELF`)

### V1 minimum

Native ELF reconnaissance reports architecture, NX where determinable, PIE, RELRO, stack canary indicators, fortify indicators, dynamic libraries, relevant imports/functions, noteworthy strings, and flag candidates. Unknown mitigation state remains `unknown`.

Optional `checksec` output may corroborate native results. V1 does not generate exploits, ROP chains, run the binary, or contact a remote service.

### V2 extensions

Pwntools workers may provide cyclic patterns/offsets, ELF exploration, packing, controlled interaction, and reusable templates. GDB and gadget adapters run only in an approved sandbox. Inspection, vulnerability analysis, construction, local testing, and remote exploitation are separate operations and approval boundaries.

## 7. Automatic classification (`ctfkited auto FILE`)

V1 classification is local and content-based:

| Input | Recommendation |
|---|---|
| PCAP/PCAPNG, image, archive, document | Forensics |
| ELF | Reverse, with optional pwn recommendation |
| PE/Mach-O | Reverse |
| Plausibly encoded text | Crypto |
| Unknown binary | Forensics |

The result includes an explanation. Auto mode does not perform network actions, execute binaries, or assume every ELF is a pwn challenge. V2 may dispatch recovered artifacts under workflow budgets.
