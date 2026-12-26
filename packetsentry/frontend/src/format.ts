/**
 * Human-readable byte count (e.g. "482.0 KB") for a selected file's
 * size. Stage 18 originally kept this as a private function inside
 * `pages/Analyze.tsx`; Stage 25's `reports/ReportFileInput.tsx` needs
 * the exact same formatting for the exact same kind of value (a
 * `File.size`), so it now lives here once instead of as two private
 * copies that could silently drift apart.
 */
export function formatFileSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}
