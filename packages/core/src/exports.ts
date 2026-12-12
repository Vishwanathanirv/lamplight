import type { DeviceReport, Report } from "./checks";
import { KIND_NAME } from "./classify";
import { keyOf } from "./zones";
import type { Issue } from "./types";

export type ExportOptions = {
  /** Hide hardware addresses (past the maker part) and the names people gave their devices. */
  redact: boolean;
  /** The name shown for a device in the app. Left out when redacting. */
  label?: (d: DeviceReport) => string;
  /** Problems ticked off, so the checklist shows them as done. */
  fixed?: (deviceKey: string | undefined, i: Issue) => boolean;
};

/** Keeps the maker part of a hardware address and hides the part that identifies one device. */
export const redactMac = (mac?: string) => (mac ? `${mac.slice(0, 8).toUpperCase()}:XX:XX:XX` : "");

/** Names that don't give away who owns what: "Camera or doorbell 2". */
export function safeNames(devices: DeviceReport[]): Map<string, string> {
  const seen: Record<string, number> = {};
  const out = new Map<string, string>();
  for (const d of devices) {
    const base = KIND_NAME[d.kind];
    seen[base] = (seen[base] ?? 0) + 1;
    out.set(d.ip, `${base} ${seen[base]}`);
  }
  return out;
}

/** A spreadsheet reads a cell that starts with = + - @ (or a control character) as a formula; a leading quote stops that. */
export function csvCell(v: string | number | undefined): string {
  let s = v === undefined ? "" : String(v);
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

const nameOf = (d: DeviceReport, o: ExportOptions, safe: Map<string, string>) => (o.redact ? safe.get(d.ip)! : (o.label?.(d) ?? d.label ?? d.hostname ?? KIND_NAME[d.kind]));

export function toCsv(report: Report, o: ExportOptions): string {
  const safe = safeNames(report.devices);
  const rows = [["Device", "Type", "IP", "MAC", "Maker", "Severity", "Problem", "Port", "Done", "How we know"]];
  const add = (d: DeviceReport | undefined, i: Issue) =>
    rows.push([d ? nameOf(d, o, safe) : "Whole network", d ? KIND_NAME[d.kind] : "", d?.ip ?? i.ip ?? "", d ? (o.redact ? redactMac(d.mac) : (d.mac ?? "")) : "", d?.vendor ?? "", i.severity, i.title, i.port?.toString() ?? "", o.fixed?.(d ? keyOf(d) : undefined, i) ? "yes" : "no", i.basis === "checked" ? "checked" : i.basis === "version" ? "version" : ""]);
  for (const d of report.devices) {
    if (!d.issues.length) rows.push([nameOf(d, o, safe), KIND_NAME[d.kind], d.ip, o.redact ? redactMac(d.mac) : (d.mac ?? ""), d.vendor ?? "", "", "Nothing to fix", "", "", ""]);
    for (const i of d.issues) add(d, i);
  }
  for (const i of report.network) add(undefined, i);
  return rows.map((r) => r.map(csvCell).join(",")).join("\n") + "\n";
}

export function toMarkdown(report: Report, o: ExportOptions, title = "Lamplight checklist"): string {
  const safe = safeNames(report.devices);
  const left = (d: DeviceReport | undefined, i: Issue) => !o.fixed?.(d ? keyOf(d) : undefined, i);
  const lines = [`# ${title}`, "", `Scanned ${report.scan.at.slice(0, 10)}${report.scan.network ? ` on ${report.scan.network}` : ""}. ${report.devices.length} devices.${o.redact ? " Hardware addresses and device names are hidden." : ""}`, ""];
  const block = (heading: string, d: DeviceReport | undefined, issues: Issue[]) => {
    const open = issues.filter((i) => i.severity !== "info");
    if (!open.length) return;
    lines.push(`## ${heading}`, "");
    for (const i of open) {
      lines.push(`- [${left(d, i) ? " " : "x"}] **${i.title}** (${i.severity})${i.port ? `, port ${i.port}` : ""}`);
      lines.push(`  ${i.why}`);
      for (const s of i.steps) lines.push(`  - ${s}`);
    }
    lines.push("");
  };
  block("Whole network", undefined, report.network);
  for (const d of report.devices) block(`${nameOf(d, o, safe)} (${KIND_NAME[d.kind]}, ${d.ip}${o.redact ? "" : d.mac ? `, ${d.mac}` : ""})`, d, d.issues);
  if (lines.length <= 4) lines.push("Nothing to fix. This is not proof of safety: it only covers what the scan could see.", "");
  return lines.join("\n");
}
