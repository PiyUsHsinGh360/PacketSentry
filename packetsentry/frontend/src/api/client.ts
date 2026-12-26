/**
 * Shared API client foundation (Stage 18).
 *
 * `API_BASE_URL` is the single source of truth for the backend
 * origin - every API module imports it from here instead of
 * hardcoding its own copy (Stage 1's `health.ts` did that; Stage 18
 * consolidates it). Matches the backend's actual bind address
 * (`app/config.py`: `host = "127.0.0.1"`, `port = 8000`) and its CORS
 * allowlist (`cors_allowed_origins`), which permits exactly
 * `http://localhost:5173` / `http://127.0.0.1:5173`.
 */
export const API_BASE_URL = "http://127.0.0.1:8000/api";

/**
 * A non-2xx response from the backend, carrying the exact
 * machine-readable `code` and human-readable `message` the API
 * returned (see `backend/app/api/schemas.py::ErrorDetail`). Callers
 * should branch on `code`, not parse `message` - `message` is for
 * display only and is not a stable identifier.
 */
export class ApiError extends Error {
  readonly code: string;
  readonly status: number;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
  }
}

/**
 * The backend was unreachable entirely (connection refused, DNS
 * failure, CORS rejection, etc.) - distinct from `ApiError`, which
 * means the backend WAS reached and returned a non-2xx response.
 * Callers use this distinction to show "backend unavailable" instead
 * of a specific validation error.
 */
export class NetworkError extends Error {
  /**
   * Explicitly declared rather than relying on `Error`'s built-in
   * `cause` option: the project's `tsconfig.app.json` targets `lib:
   * ["ES2020", ...]`, which predates the ES2022 `Error.cause`
   * ambient type declaration, so TypeScript does not know `Error`
   * has a `cause` property at this lib level. Declaring it directly
   * on the subclass - the same pattern `ApiError` above already uses
   * for `code`/`status` - fixes the compile error without touching
   * `tsconfig` (which would affect every file in the project, not
   * just this one) and without changing runtime behavior at all: the
   * value was always being assigned via `this.cause = cause`, this
   * only makes its type explicit.
   */
  readonly cause?: unknown;

  constructor(cause: unknown) {
    super("Could not reach the PacketSentry backend.");
    this.name = "NetworkError";
    this.cause = cause;
  }
}
