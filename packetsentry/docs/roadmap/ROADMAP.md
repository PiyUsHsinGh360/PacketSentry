# Thirty-day candidate plan

UNVERIFIED calendar assumption — days 1–2 cover audit and review, day 3 planning. Reconcile with actual start before implementation. Charge extra elapsed days against buffer and cuts. One owner works sequentially. [Decisions](../architecture/DECISIONS.md) and [contracts](../architecture/FINAL_ARCHITECTURE.md) govern acceptance.

Each package ends with fresh review against its failing fixture. Record branch, revision, command, result, risks and next action at interruption. A rejected package blocks its dependents. Use wp/<ID>-<short-name> for implementation.

Package | Day-by-day objective | Findings | Days | Model | Dependencies
---|---|---|---|---|---
[PS-001](packages/WP-PS-001.md) | 4 native baseline, document environment and review | AUD-BASE-001 | 4 | Sol 6.2 | Stage 3
[PS-002](packages/WP-PS-002.md) | 5 snapshot and manifest. 6 stale response guards. 7 cross-page identity and review | AUD-DATA-001, AUD-COR-002, AUD-UX-001, REV-001 | 5–7 | Astra 6.3 | PS-001
[PS-003](packages/WP-PS-003.md) | 8 record bounds. 9 frame and time ledger. 10 reconciliation and review | AUD-ING-001, AUD-ING-002, AUD-ING-003, AUD-PRO-001 | 8–10 | Astra 6.3 | PS-002
PS-004 | 11 layer and conversation boundaries. 12 ARP evidence, intervals, counts and review | AUD-FLW-001, AUD-FLW-002, AUD-DET-001, AUD-DET-002, REV-002, REV-004, REV-005 | 11–12 | Astra 6.3 | PS-003
PS-005 | 13 local protection. 14 worker and resource limits. 15 cancellation, cleanup and admission review | AUD-SEC-001, AUD-API-001, AUD-PERF-001 | 13–15 | Astra 6.3 | PS-004
PS-007 | 16 limit observations, bypass grouped promotion, review duplicates | AUD-COR-001 | 16 | Sol 6.2 | PS-005
PS-008 | 17 same-run HTML and JSON. 18 UTC, warnings, accessible evidence display, review and freeze | AUD-API-002, AUD-UX-002, REV-003 | 17–18 | Astra 6.3 | PS-007
PS-006 | 19 freeze truth schema. 20 independent fixtures. 21 score, review misses and disable failing rules | AUD-EVAL-001 | 19–21 | Sol 6.2 | PS-008 and independent evaluator
## Protected time

Day | Work
---|---
22 | Usage-limit recovery and interrupted sessions
23 | Rejected-review fixes, fresh review and scope freeze
24 | Native clean launch, local service and offline trace
25 | Replay identity, stale results, frame counts and timestamps
26 | Combined capacity boundaries, resource use, cancellation and cleanup
27 | Blocker fixes and dependent regression review
28 | Independent analyst verifies every export against original frames
29 | Full native regression, repeat interrupted checks, freeze artifacts
30 | Owner decides supervised candidate or fixture-only demonstration

## Cut order

First drop optional polish, then any experimental periodic rule and then scan work. Base estimates already assume ARP only, so these cuts buy no guaranteed time. Next reduce input variants and tested ceilings with explicit refusal, down to single-domain ARP if needed. If buffer runs out or a gate fails, switch to an internal fixture demonstration. Protect identity, accounting, same-run export, local protection, independent handoff and the final week.

PS-009 commercial packaging follows a separate clearance decision. Case management, intelligence feeds, graphs, AI and PDF are outside the deadline. Detail each later package when its turn arrives.
