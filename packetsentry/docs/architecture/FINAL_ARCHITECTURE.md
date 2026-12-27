# Changes to the single-capture path

[Decisions](DECISIONS.md) define scope and numeric limits. All contracts here are proposed. Model names denote new boundary types unless explicitly identified as existing.

## D2 · Run ownership

App owns a discriminated union of idle, selected, pending, complete, incomplete, rejected and failed. Selection, reset, cancellation and unmount invalidate pending ownership before any asynchronous action. Generate a UUID per submit. Send it in X-Run-ID and require the same ID on success. Guard progress, failure, completion, cleanup, object URLs and downloads by the current attempt. Abort superseded fetches. Clear the old preview and revoke its URL. Route changes render the same App state. Refresh starts empty.

POST /api/v2/analyze accepts a raw capture body. File name is optional display metadata, passed as bounded percent-encoded UTF-8 in X-Capture-Name, decoded once and escaped for output. Use a generated download name. Stream into a bounded byte buffer while hashing, then seal as immutable bytes. A seekable in-memory reader supplies both structural inspection and decoding from those bytes. Record the original digest once. No per-run disk store. Preserve the internal path-based API via a separate adapter for existing callers.
## D3–D5 · Pydantic and TypeScript boundary

Model | Fields and invariants
---|---
CaptureIdentity | sha256 lowercase hex, byte_count integer, display_name text, format, byte_order, link_type, snaplen. Omit digest if intake stopped early.
RunManifest | schema_version, run_id UUID, capture, application revision, decoder version, enabled rule IDs with versions and parameters, disabled rules and reasons, applied limits, generated_at UTC. Keep generation time outside evidence.
FrameRecord | frame_no one-based from physical record order before decoding, byte_offset of record header, seconds and micros integers, caplen, wirelen, decode state and optional reason. Bounds checked before slicing. Preserve zero-based internal indices via one explicit mapping.
Conversation | run ID, network and transport protocol, sorted numeric address/port endpoints, per-frame direction and references. First observed is descriptive only. Count distinct IPs once per conversation. Label totals as IP conversation endpoints. ARP addresses have a separate count.
Observation | run-scoped ID, rule and version, observed facts, uncertainty, benign explanation, ordered unique frame references, min/max time derived from those frames and optional conversation keys. Display frame numbers and a verifiable reason for each reported value. Raw observations replace ordinal-only finding keys.
Coverage | structural_total nullable, visited, decoded, skipped, failed, remaining nullable, per-reason counts, affected frames, enabled/completed/failed rules, disabled scope and first limit. visited = decoded + skipped + failed. Known total = visited + remaining. Unknown denominators remain unknown.
RunResult | manifest, coverage, observations. Freeze nested collections or serialize once before rendering. Validate references against the manifest and physical frame table. Public DTOs omit server paths and exception text.

Validate magic, version, link type, timestamp fractions, snaplen, captured and original lengths, bounds and framing before interpretation. Reject truncation, unsupported layers or unknown context per D3–D5. Compare decoded and structural record counts. Compute elapsed intervals using integer microseconds. Out-of-order records keep frame order. Show time order separately with frame-number tie breaks. Only count packet activity by actual packet timestamps.
## D6–D7 · Completion and export

A complete run requires all structural records accounted for, zero skipped, failed or remaining, no exceeded budget, at least one enabled rule and every enabled rule completed. Show “No enabled rule fired” only on a complete empty run with scope visible. ARP observations expose sender IP, old and new hardware addresses, exact change frames and timestamps. Keep unknown intent explicit. No claims of successful login or compromise.

Return HTTP 200 with a tagged complete response containing RunResult and escaped static HTML rendered from that exact result in the same request. Download JSON from the returned result and HTML from its paired string. No second analysis. Include identity, versions, UTC times, limitations, complete evidence lists and rule parameters in both. Deduplicate repeated references through a frame table. If rendering fails, return a structured failure. Never reuse an older export.

An incomplete 200 carries diagnostic coverage only. Reject unsupported or invalid captures with 415 or 422, byte excess with 413, concurrent submissions with 409, exhausted processing limits with a named incomplete state, and internal failure with sanitized 500. Return a typed problem code, safe message, run ID when valid, stage, known counts and corrective action. Every page derives status from the same union.
## D8 · Local service

Bind only to 127.0.0.1. Check literal Host including configured port before body reads. Serve the built frontend on the same origin for the candidate. Disallow foreign origins and missing Origin on browser POST. Allow only the explicit development origin during development. Generate a random session secret at launch. Deliver it to the local UI via a one-time launch fragment, clear the fragment immediately and keep the secret in memory. Never log it. Require a custom header checked before reading the body. Prevent caching, restrict script and connection sources to self and sandbox the report preview without script execution. Disable interactive API docs and unused endpoints in candidate mode.

Reserve a single job slot before reading. Enforce D6 during streaming even without Content-Length and before allocating each new table entry. Run bounded analysis in a disposable local child using standard-library process facilities. Parent owns timeout, disconnect, termination, joining and slot release in a finally path. Set wall-time and process-memory budgets from PS-005 measurements before release. UNVERIFIED until native Windows termination, memory enforcement and stale-job checks pass. Record only stage, safe error class, run ID and approved manifest fields in local diagnostic output.
## Migration gates

1. PS-001 captures the native baseline. PS-002 adds run ownership and the byte snapshot behind an additive adapter. Keep legacy callers working during development.
2. PS-003 validates and numbers physical records. PS-004 binds observations to those records and replaces unreliable aggregates. Only fixture callers exercise the new path until it passes.
3. PS-005 installs local admission and worker controls. PS-007 enforces observation budgets and prevents duplicate promotion before enabling the candidate path.
4. PS-008 switches pages and downloads atomically to the completed response. Exclude legacy upload/report and evaluation routes from candidate mode. PS-006 then evaluates a frozen build.
5. Any failed gate disables candidate availability. Roll back the affected package in development and re-run its dependent evidence checks. Never silently fall back to a legacy result.
