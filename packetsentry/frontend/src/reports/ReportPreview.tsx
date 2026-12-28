import { useEffect, useState } from "react";

interface ReportPreviewProps {
  blob: Blob;
  filename: string;
}

/**
 * Stage 25: renders the backend's generated HTML report SAFELY.
 *
 * SECURITY DECISION (read before changing this file): the report body
 * comes from `POST /api/v1/analyze/report`, which embeds
 * attacker-influenced data - packet-derived hostnames, finding
 * explanations, the uploaded filename itself (see
 * `report_renderer.py`'s own security note: several fields
 * "ultimately derive from attacker-controlled packet content"). The
 * backend's Jinja2 autoescaping means this HTML is not KNOWN to
 * contain a working script payload today, but this component treats
 * it as untrusted regardless, on the same principle the rest of this
 * project already applies to backend-derived strings (see
 * `design-system/Alert.tsx`'s docstring) - a defense should not
 * depend on a second system's escaping never regressing.
 *
 * `dangerouslySetInnerHTML` was deliberately rejected: that renders
 * the report INTO this application's own DOM, in this application's
 * own origin, with full access to this page's cookies, storage, and
 * JavaScript context if anything in the HTML ever executed. Instead,
 * the report is rendered inside an `<iframe>` with `sandbox=""` (every
 * restriction Chromium/Firefox support, none re-enabled): no scripts,
 * no forms, no same-origin access, no top-level navigation, no
 * popups. A `blob:` URL additionally gets an opaque origin of its own
 * in a sandboxed iframe, so even if the empty `sandbox` attribute
 * were somehow bypassed, the frame could not read this application's
 * origin's cookies/storage/DOM. The report is static HTML with
 * inline/self-contained styling (`report_renderer.py`'s own
 * docstring: "static, self-contained HTML") - it needs no script
 * execution to render or read correctly, so this is not a
 * functionality trade-off, only a security one with no downside.
 *
 * OBJECT URL LIFECYCLE: created once per `blob` via `useEffect` (not
 * `useMemo`, which is not guaranteed exactly-once under React 18
 * Strict Mode and would risk creating an object URL nothing ever
 * revokes), and revoked in that same effect's cleanup - on `blob`
 * changing (a new report replacing an old preview) and on unmount
 * (navigating away from Reports). Exactly one object URL is ever live
 * for this component at a time.
 */
export function ReportPreview({ blob, filename }: ReportPreviewProps) {
  const [previewUrl, setPreviewUrl] = useState<string | null>(null);

  useEffect(() => {
    const url = URL.createObjectURL(blob);
    setPreviewUrl(url);
    return () => URL.revokeObjectURL(url);
  }, [blob]);

  if (!previewUrl) return null;

  return (
    <iframe
      src={previewUrl}
      title={`FORENSICQ report preview: ${filename}`}
      sandbox=""
      className="h-[60vh] w-full min-w-0 bg-white sm:h-[70vh]"
    />
  );
}