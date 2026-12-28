import { API_BASE_URL, NetworkError } from "./client";

export interface HealthResponse {
  status: string;
  service: string;
  version: string;
}

/**
 * Fetch backend health status.
 *
 * Throws `NetworkError` if the backend could not be reached at all,
 * or a plain `Error` for an unexpected non-200 response, so callers
 * can distinguish "backend unavailable" from "backend returned an
 * error" (Stage 18 - previously this only threw a single generic
 * `Error` for both cases).
 */
export async function fetchHealth(): Promise<HealthResponse> {
  let response: Response;
  try {
    response = await fetch(`${API_BASE_URL}/health`, { signal: AbortSignal.timeout(5000) });
  } catch (cause) {
    throw new NetworkError(cause);
  }

  if (!response.ok) {
    throw new Error(`Health check failed with status ${response.status}`);
  }

  return response.json() as Promise<HealthResponse>;
}