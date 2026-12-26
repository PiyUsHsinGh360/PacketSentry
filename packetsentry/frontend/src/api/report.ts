import { API_BASE_URL, NetworkError } from "./client";
import { toApiError } from "./analyze";

/**
 * Submit a capture file to `POST /api/v1/analyze/report` and return
 * the response body as a `Blob`.
 *
 * Request contract is identical to `analyzeCapture` (a single
 * `multipart/form-data` field named `file`) and so is the error
 * contract (`{ detail: { code, message } }` on any non-2xx status) -
 * confirmed by reading `backend/app/api/routes_analyze.py`, where
 * both routes share the same `_analyze_uploaded_file()` upload/
 * validation/error-mapping path. `toApiError` is imported from
 * `analyze.ts` rather than reimplemented, so the two modules cannot
 * drift on error handling.
 *
 * The success response is treated as an opaque `Blob`, not parsed as
 * text or JSON: the backend returns `Content-Type: text/html` with NO
 * `Content-Disposition` header (confirmed in `routes_analyze.py` and
 * `backend/tests/test_api_report.py::test_valid_upload_returns_html_report`)
 * - this is a static, self-contained HTML document rendered inline,
 * never a PDF, and the backend supplies no filename of its own. The
 * frontend derives a download filename itself (see
 * `reports/ReportActions.tsx`) rather than inventing one the backend
 * never sent.
 *
 * Throws the same `NetworkError`/`ApiError` types `analyzeCapture`
 * does, for the same reasons.
 */
export async function generateReport(file: File): Promise<Blob> {
  const formData = new FormData();
  formData.append("file", file);

  let response: Response;
  try {
    response = await fetch(`${API_BASE_URL}/v1/analyze/report`, {
      method: "POST",
      body: formData,
    });
  } catch (cause) {
    throw new NetworkError(cause);
  }

  if (!response.ok) {
    throw await toApiError(response);
  }

  return response.blob();
}
