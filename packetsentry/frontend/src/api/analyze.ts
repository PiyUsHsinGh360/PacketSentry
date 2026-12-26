import { API_BASE_URL, ApiError, NetworkError } from "./client";
import type { AnalyzeResponse, ErrorDetail } from "./types";

/**
 * Submit a capture file to `POST /api/v1/analyze` and return the
 * parsed, successful response.
 *
 * Throws:
 * - `NetworkError` if the backend could not be reached at all.
 * - `ApiError` for any non-2xx response, carrying the backend's own
 *   `code`/`message` from its JSON `{ detail: ErrorDetail }` body
 *   (see `backend/app/api/routes_analyze.py`). If the response body
 *   doesn't match that shape (should not happen against this
 *   backend, but defensive against an unexpected proxy/error page),
 *   falls back to a generic `INTERNAL_ERROR`-coded `ApiError` rather
 *   than throwing an unrelated JSON-parsing error.
 *
 * This function does not retry, cache, or transform the response
 * beyond parsing JSON - findings, statistics, and risk scores are
 * rendered exactly as the backend returned them.
 */
export async function analyzeCapture(file: File): Promise<AnalyzeResponse> {
  const formData = new FormData();
  formData.append("file", file);

  let response: Response;
  try {
    response = await fetch(`${API_BASE_URL}/v1/analyze`, {
      method: "POST",
      body: formData,
    });
  } catch (cause) {
    throw new NetworkError(cause);
  }

  if (!response.ok) {
    throw await toApiError(response);
  }

  return response.json() as Promise<AnalyzeResponse>;
}

/**
 * Shared non-2xx -> `ApiError` conversion for every `/api/v1/analyze*`
 * route. Exported (Stage 25) so `api/report.ts` reuses this exact
 * logic for `POST /api/v1/analyze/report` instead of a second copy -
 * both routes return the identical `{ detail: ErrorDetail }` error
 * shape (see `backend/app/api/routes_analyze.py`'s shared
 * `_analyze_uploaded_file()`), so their error handling must not be
 * allowed to silently drift apart.
 */
export async function toApiError(response: Response): Promise<ApiError> {
  try {
    const body = (await response.json()) as { detail?: ErrorDetail };
    if (body.detail && typeof body.detail.code === "string" && typeof body.detail.message === "string") {
      return new ApiError(response.status, body.detail.code, body.detail.message);
    }
  } catch {
    // Response body wasn't JSON, or didn't match the expected shape -
    // fall through to the generic error below.
  }
  return new ApiError(
    response.status,
    "INTERNAL_ERROR",
    "An unexpected error occurred while contacting the backend."
  );
}
