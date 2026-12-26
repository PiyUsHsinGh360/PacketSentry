import { API_BASE_URL, NetworkError } from "./client";
import { toApiError } from "./analyze";
import type { EvaluationReport } from "./types";

/**
 * Fetch the detector evaluation report from `GET /api/v1/evaluation`
 * (Stage 26). Reuses `toApiError` from `api/analyze.ts` - the same
 * `{ detail: ErrorDetail }` error shape every `/api/v1/*` route
 * returns - rather than a second copy of error-response parsing.
 *
 * Throws:
 * - `NetworkError` if the backend could not be reached at all.
 * - `ApiError` for any non-2xx response.
 *
 * This function does not compute, cache, retry, or transform any
 * metric - the response is the existing backend `EvaluationReport`,
 * parsed and returned exactly as received.
 */
export async function fetchEvaluationReport(): Promise<EvaluationReport> {
  let response: Response;
  try {
    response = await fetch(`${API_BASE_URL}/v1/evaluation`);
  } catch (cause) {
    throw new NetworkError(cause);
  }

  if (!response.ok) {
    throw await toApiError(response);
  }

  return response.json() as Promise<EvaluationReport>;
}
