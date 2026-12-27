# PS-003 · Account for every frame

Days 8–10 · Astra 6.3 · wp/PS-003-frame-ledger · depends on accepted PS-002. AUD-ING-001, AUD-ING-002, AUD-ING-003, AUD-PRO-001. Apply D3–D6 and the FrameRecord and Coverage contracts.

## Files

Read backend/app/ingestion/{validators,structural_validator,pcap_reader,errors}.py, backend/app/normalization/{packet_model,result,service}.py, backend/app/analysis/{run,analysis_model,analyzer}.py, backend/app/api/schemas.py, backend/tests/test_ingestion_{reader,service,validators}.py and docs/review/scratch/blind/oracle.py. PS-002 introduces run.py. Paths start at packetsentry.

Allowed changes only those backend application modules, new backend/app/ingestion/records.py, new backend/tests/test_frame_ledger.py and an append-only docs/STATE.md checkpoint. Preserve original reader tests and the legacy path API.

## Failing cases first

Build tiny byte fixtures with struct, independent of Scapy. Generate both byte orders. Write expected record offsets, times, byte lengths and frame numbers before invoking the product. Encode three distinct frames with the middle decoder forced to fail. Assert frame 3 retains its number, counts reconcile, and a complete result is impossible. Record pre-change behavior for zero captured length, wire length smaller than captured, truncated header/body, snaplen conflict, excessive fractional time, unsupported link, nanosecond PCAP and PCAPNG. Include a known good prefix in the truncation cases. Check microseconds 1 and 2 at the same epoch, identical timestamps and decreasing timestamps. Verify no frame number derives from sorting.

## Design

Day 8 parse the sealed snapshot once. Validate the 24-byte global header and each 16-byte record header. Require version 2.4, supported magic and link, positive bounded captured length equal to wire length, within snaplen and remaining bytes. Reject over 65,535 captured bytes per frame for this candidate to avoid implicit decoder clipping. Enforce D6 before adding records. Reject empty captures. Return offset and reason for first structural error. Mark totals unknown when scanning stopped.

Day 9 retain indices and offsets into immutable bytes. Decode only validated slices with explicit Ethernet dispatch. Use header metadata as the time and length authority, preserve both UTC components and derive relative times by integer subtraction. Reject missing time, unsupported layers and ambiguous protocol contexts before rule evaluation. PS-004 owns deeper role and conversation semantics. Until its checks exist, keep candidate eligibility closed for uncertain layers.

Day 10 distinguish structural rejection from incomplete decoding. Account once per visited physical frame even if a decoder returns opaque data. Continue only at a proven boundary, preserve remaining frame numbers, and expose an explicit reason for each gap. Exclude unvalidated protocol facts from evidence. Adapt zero-based internal indices exactly once. Avoid a second read from the original path.

## Acceptance

~~~powershell
Push-Location backend
.venv/Scripts/python.exe -m pytest -q tests/test_frame_ledger.py tests/test_run_identity.py
.venv/Scripts/python.exe -m pytest -q tests/test_ingestion_reader.py tests/test_ingestion_service.py tests/test_ingestion_validators.py tests/test_normalization_service.py
.venv/Scripts/python.exe -m pytest -q
Pop-Location
git diff --check
~~~

Require exact byte-oracle equality, distinct microseconds and explicit status for every negative fixture. Include below, at and above the byte, record and per-frame limits, varying one constraint at a time. Test the 65,535-byte reader boundary independently of higher-layer eligibility. Reviewer checks that a structurally valid unsupported record cannot vanish and incomplete output cannot enable export.

## Rollback

Disable candidate intake, revert the record adapter and its consumers together and retain PS-002 ownership checks. Keep the previous parser development-only until the new acceptance cases pass.
