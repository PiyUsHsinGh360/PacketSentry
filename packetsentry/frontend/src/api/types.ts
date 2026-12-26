/**
 * Frontend types for the analysis API contract (Stage 18).
 *
 * These are derived directly from the actual backend Pydantic models
 * - never invented or inferred from memory. Source of truth for each
 * type is noted below; if the backend model changes, this file must
 * be re-derived from source, not guessed.
 *
 * Deliberately NOT reproduced here: anything the backend does not
 * expose (attacker identity, ATT&CK mapping, malware family,
 * confidence percentages, external intelligence). If a field isn't
 * in these types, PacketSentry doesn't have it - the frontend must
 * not invent a field to fill a gap.
 */

// --- backend/app/analysis/analysis_model.py ---

export type AnalysisStatus = "SUCCESS" | "INVALID_INPUT";

/**
 * Counts observed at each pipeline stage. Present even for a SUCCESS
 * result with zero findings - a real "nothing suspicious happened"
 * result looks different from a broken one only through these
 * numbers, never through a fabricated summary.
 */
export interface ProcessingStatistics {
  total_packets_read: number;
  successfully_normalized_packets: number;
  malformed_packets_skipped: number;
  flow_count: number;
  arp_observation_count: number;
  host_count: number;
  window_count: number;
  raw_detection_count: number;
  correlated_finding_count: number;
  finding_count: number;
}

// --- backend/app/detection/engine.py ---

/**
 * A non-fatal per-detector failure. `message` is a fixed, sanitized,
 * client-safe string (Stage 17 hardening) - never the detector's raw
 * exception text. The presence of a detector error does NOT mean the
 * whole analysis failed; other detectors' findings are unaffected.
 */
export interface DetectorExecutionError {
  detector_id: string;
  error_type: string;
  message: string;
}

// --- backend/app/detection/detector_base.py ---

/**
 * One detector firing once. Not itself scored or correlated - the
 * raw observation a Finding is ultimately built from.
 */
export interface RawDetection {
  detector_id: string;
  /** Timestamp from the CAPTURE data, never wall-clock "now". */
  observed_at: number | null;
  affected_flow_keys: string[];
  affected_hosts: string[];
  observed_metrics: Record<string, unknown>;
  triggering_conditions: Record<string, unknown>;
  explanation: string;
  evidence_packet_indices: number[];
}

// --- backend/app/correlation/correlation_model.py ---

export interface CorrelationReason {
  rule: string;
  detail: string;
}

// --- backend/app/findings/finding_model.py ---

export type Severity = "INFO" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export type EvidenceConfidence = "LOW" | "MEDIUM" | "HIGH";

/**
 * Every component that contributed to `risk_score` - auditable per
 * finding, never a black box. `risk_score` is a deterministic
 * heuristic PRIORITIZATION score (0-100), not a probability of
 * compromise - see the backend's own module docstring
 * (`app/findings/risk_scorer.py`). The frontend must represent it as
 * exactly that: a priority signal, never a likelihood.
 */
export interface RiskScoreBreakdown {
  base_evidence_strength: number;
  supporting_evidence_bonus: number;
  correlation_bonus: number;
  scope_bonus: number;
  sustained_activity_bonus: number;
  raw_total: number;
  clamped_score: number;
}

export interface Finding {
  finding_id: string;
  title: string;
  category: string;
  severity: Severity;
  risk_score: number;
  risk_score_breakdown: RiskScoreBreakdown;
  evidence_confidence: EvidenceConfidence;
  detector_ids: string[];
  supporting_detection_count: number;
  primary_host: string | null;
  affected_hosts: string[];
  affected_flow_keys: string[];
  evidence_packet_indices: number[];
  observed_at_range: [number | null, number | null];
  explanation: string;
  /** Category-specific caveats only - never generic boilerplate. */
  limitations: string[];
  correlation_reasons: CorrelationReason[];
  detections: RawDetection[];
}

// --- backend/app/api/schemas.py ---

/**
 * Successful `POST /api/v1/analyze` response body. `status` is
 * always `"SUCCESS"` here in practice - an `INVALID_INPUT` result is
 * surfaced as an HTTP error response instead (see `AnalyzeApiError`
 * below), never as a 200 body carrying a failure status.
 */
export interface AnalyzeResponse {
  status: AnalysisStatus;
  filename: string;
  capture_format: string | null;
  statistics: ProcessingStatistics;
  findings: Finding[];
  detector_errors: DetectorExecutionError[];
}

/**
 * Machine-readable error body for a non-2xx `/api/v1/analyze`
 * response. `code` is one of the ingestion failure codes the backend
 * can actually surface to a client (`app/ingestion/errors.py`'s
 * `IngestionErrorCode`, minus `FILE_NOT_FOUND`/`UNREADABLE_FILE`,
 * which the backend deliberately never exposes since only it
 * controls the upload's temp path) or a small fixed set of API-level
 * codes. Typed as `string` rather than a closed union so an unknown
 * future code still displays its own safe, pre-sanitized `message`
 * instead of being silently mishandled by the frontend.
 */
export type AnalyzeErrorCode =
  | "OVERSIZED_CAPTURE"
  | "UNSUPPORTED_FORMAT"
  | "CORRUPTED_CAPTURE"
  | "EMPTY_CAPTURE"
  | "INTERNAL_ERROR"
  | "VALIDATION_ERROR"
  | (string & {});

/**
 * Body of the `{ "detail": ErrorDetail }` JSON FastAPI returns for a
 * non-2xx `/api/v1/analyze` response - `code` is `AnalyzeErrorCode`,
 * `message` is always a human-readable, already-sanitized string
 * (never a raw exception repr or a server filesystem path; see the
 * backend's own docstring on this exact model).
 */
export interface ErrorDetail {
  code: AnalyzeErrorCode;
  message: string;
}

// --- backend/app/evaluation/evaluation_model.py (Stage 26) ---

/**
 * Aggregated true/false positive/negative counts and derived
 * precision/recall/F1 for one detector across the built-in labeled
 * corpus. `precision`/`recall`/`f1` are `null` (never `0`) when their
 * denominator is genuinely zero - e.g. a detector that was never
 * expected to fire in any case has an undefined recall, not a recall
 * of zero. The frontend must preserve this distinction and never
 * render `null` as `0%`.
 */
export interface DetectorMetrics {
  detector_id: string;
  true_positives: number;
  false_positives: number;
  false_negatives: number;
  true_negatives: number;
  precision: number | null;
  recall: number | null;
  f1: number | null;
}

/**
 * Response body for `GET /api/v1/evaluation` - the existing Stage 16
 * evaluation harness's report, returned as-is. `case_count` is the
 * size of the built-in labeled corpus the harness was run against;
 * every detector currently registered by
 * `app.analysis.analyzer.build_default_registry()` appears exactly
 * once in `detector_metrics`.
 */
export interface EvaluationReport {
  case_count: number;
  detector_metrics: DetectorMetrics[];
}