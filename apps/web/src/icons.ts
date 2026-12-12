import { SEVERITY_RANK, type Kind, type Severity } from "@lamplight/core";

/** Simple line pictograms, drawn on a 24-unit grid. */
export const ICON: Record<Kind, string> = {
  router: "M4 15h16v5H4zM8 15l-2-6M16 15l2-6M7.5 17.5h.01M11 17.5h5",
  computer: "M4 6h16v10H4zM2 19h20M10 16v3h4v-3",
  phone: "M8 3h8v18H8zM11 18h2",
  tv: "M3 5h18v12H3zM8 21h8M12 17v4",
  speaker: "M7 3h10v18H7zM12 14.5m-3 0a3 3 0 1 0 6 0a3 3 0 1 0-6 0M12 7h.01",
  camera: "M3 8h12v8H3zM15 11l6-3v8l-6-3M7 12h.01",
  printer: "M6 9V3h12v6M6 17H3v-8h18v8h-3M6 14h12v7H6z",
  nas: "M5 3h14v18H5zM8 7h8M8 11h8M8 15h3M15 17h.01",
  console: "M6 9h12a4 4 0 0 1 0 8l-2-2H8l-2 2a4 4 0 0 1 0-8zM8 11v3M6.5 12.5h3M15.5 12h.01M17 13.5h.01",
  smart: "M9 18h6M10 21h4M12 3a6 6 0 0 0-3.5 10.9c.6.5 1 1.2 1 2.1h5c0-.9.4-1.6 1-2.1A6 6 0 0 0 12 3z",
  unknown: "M9.5 9a2.5 2.5 0 1 1 3.5 2.3c-.6.3-1 .9-1 1.6V14M12 17.5h.01M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z",
};

export const toneOf = (s: Severity | null) => (!s || s === "info" ? "var(--ok)" : SEVERITY_RANK[s] >= 3 ? "var(--risk)" : s === "medium" ? "var(--warn)" : "var(--ok)");
