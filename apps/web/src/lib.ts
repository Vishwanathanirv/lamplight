import { useMemo, useSyncExternalStore } from "react";
import { useLive } from "./live";
import { analyse, compare, gradeOf, hardening, ipNum, isolateGadgets, KIND_NAME, ringOf, SCENARIOS, scoreOf, setOui, ZONE_NAME, type Change, type DeviceReport, type Hardening, type Issue, type OuiTable, type Report, type Scan, type Zone } from "@lamplight/core";

/* ───────────── A tiny store backed by localStorage */

function store<T>(key: string, fallback: T) {
  let value: T = fallback;
  try {
    const raw = localStorage.getItem(key);
    if (raw) value = JSON.parse(raw) as T;
  } catch {
    /* private mode or bad data: start fresh */
  }
  const listeners = new Set<() => void>();
  return {
    get: () => value,
    set(v: T) {
      value = v;
      try {
        localStorage.setItem(key, JSON.stringify(v));
      } catch {
        /* storage full: keep it for this visit */
      }
      listeners.forEach((l) => l());
    },
    use(): T {
      return useSyncExternalStore(
        (l) => (listeners.add(l), () => listeners.delete(l)),
        () => value,
      );
    },
  };
}

export type SavedScan = { id: string; name: string; scan: Scan; demo?: boolean };

/** The three simulated networks, plus last week's version of the first so there is something to compare. */
const DEMO: SavedScan[] = SCENARIOS.flatMap((s) => [
  { id: `sim-${s.id}`, name: `Simulated: ${s.name}`, scan: s.scan, demo: true },
  ...(s.before ? [{ id: `sim-${s.id}-before`, name: `Simulated: ${s.name}, a week earlier`, scan: s.before, demo: true }] : []),
]);
const FIRST = { now: "sim-flat", before: "sim-flat-before" };

const own = store<SavedScan[]>("lamplight-scans-v1", []);
const active = store<{ now: string; before: string | null }>("lamplight-active-v2", FIRST);
/** What you called each device and the tag you gave it, keyed by MAC address (or IP). */
const places = store<Record<string, { tag?: string; name?: string }>>("lamplight-places-v2", {});
/** Which network you've put each device on (main, guest or gadgets), and whether to pretend every gadget has been moved. */
const chosenZones = store<Record<string, Zone>>("lamplight-zones-v1", {});
const isolation = store<boolean>("lamplight-isolate-v1", false);
/** Problems you've ticked off, keyed by device + problem. */
const done = store<Record<string, number>>("lamplight-done-v1", {});

export const issueKey = (deviceKey: string | undefined, i: { id: string; port?: number }) => `${deviceKey ?? "network"}|${i.id}|${i.port ?? ""}`;
export const useDone = () => done.use();
/** The ticked-off problems right now, for key presses that arrive faster than a redraw. */
export const getDone = () => done.get();
export function toggleDone(key: string) {
  const cur = { ...done.get() };
  if (cur[key]) delete cur[key];
  else cur[key] = Date.now();
  done.set(cur);
}

export const useScans = () => [...own.use(), ...DEMO];
export const useActive = () => active.use();
export const setActive = (v: { now: string; before: string | null }) => active.set(v);
export function addScan(name: string, scan: Scan): SavedScan {
  const s = { id: `own-${Date.now().toString(36)}`, name, scan };
  own.set([s, ...own.get()]);
  // The newest scan becomes "now"; the one it replaced becomes "before", unless that was the
  // example home, which has nothing to do with yours.
  const prev = active.get().now;
  active.set({ now: s.id, before: prev.startsWith("sim-") ? null : prev });
  return s;
}
export function removeScan(id: string) {
  own.set(own.get().filter((s) => s.id !== id));
  const a = active.get();
  if (a.now === id || a.before === id) active.set(FIRST);
}

export const keyOf = (d: { mac?: string; ip: string }) => d.mac?.toUpperCase() || d.ip;
export const usePlaces = () => places.use();
export function place(key: string, patch: { tag?: string; name?: string }) {
  const cur = places.get();
  places.set({ ...cur, [key]: { ...cur[key], ...patch } });
}

/* ───────────── Vendor table, loaded once in the background */

let ouiReady = false;
const ouiListeners = new Set<() => void>();
fetch("/oui.json")
  .then((r) => (r.ok ? r.json() : null))
  .then((t: OuiTable | null) => {
    if (!t) return;
    setOui(t);
    ouiReady = true;
    ouiListeners.forEach((l) => l());
  })
  .catch(() => {
    /* vendor names are a nicety; everything works without them */
  });
const useOui = () =>
  useSyncExternalStore(
    (l) => (ouiListeners.add(l), () => ouiListeners.delete(l)),
    () => ouiReady,
  );

/** The current report, the previous scan's changes, and who's new. */
export function useHome(): { report: Report; changes: Change[]; isNew: (d: DeviceReport) => boolean; now: SavedScan; before?: SavedScan; live: boolean } {
  const scans = useScans();
  const a = useActive();
  const oui = useOui();
  const lv = useLive();
  const liveScan = lv.status !== "off" ? lv.state?.scan : null;
  const saved = scans.find((s) => s.id === a.now) ?? DEMO[0];
  // While live mode is connected, the plan shows what the scanner sees right now.
  const now = useMemo<SavedScan>(() => (liveScan ? { id: "live", name: "Live", scan: liveScan } : saved), [liveScan, saved]);
  const before = liveScan ? undefined : a.before ? scans.find((s) => s.id === a.before && s.id !== now.id) : undefined;
  const started = lv.state?.started;
  const presence = lv.state?.presence;
  const savedNames = usePlaces();
  return useMemo(() => {
    const report = analyse(now.scan);
    nameDevices(report.devices, savedNames);
    const changes = before ? compare(before.scan, now.scan) : [];
    const joined = new Set(changes.filter((c) => c.type === "joined").map((c) => keyOf(c.device)));
    // Live: new means it turned up after live mode started.
    const isNew = liveScan && presence && started ? (d: DeviceReport) => (presence[keyOf(d)]?.firstSeen ?? "") > started : (d: DeviceReport) => joined.has(keyOf(d));
    return { report, changes, isNew, now, before, live: !!liveScan };
    // `oui` is listed because loading the vendor table changes what analyse() finds.
  }, [now, before, oui, liveScan, presence, started, savedNames]);
}

/** A real name if the device gives one; otherwise null (so it gets a numbered type label). */
export function realName(d: DeviceReport, saved?: { name?: string }): string | null {
  const own = saved?.name?.trim();
  if (own) return own;
  const announced = d.details?.name?.trim();
  if (announced && !/^[0-9a-f]{12,}$/i.test(announced)) return announced;
  // "Ravis-iPhone.local" reads as "Ravis iPhone".
  const host = d.hostname?.replace(/\.(home|lan|local|localdomain|internal)$/i, "").replace(/[-_]+/g, " ").trim();
  // A hostname that's just the model/chip or a MAC isn't really a name.
  if (host && !/^(esp|espressif|tuya|localhost|android|amazon|unknown)[-_ ]?[0-9a-f]*$/i.test(host) && host.length > 1) return host;
  return null;
}

/**
 * Fills in each device's `label`: its own name if it has one, else a friendly type with a number,
 * like "Smart home gadget 3", so a room full of identical bulbs stops reading as "Espressif".
 */
export function nameDevices(devices: DeviceReport[], saved: Record<string, { room?: string; name?: string }>) {
  const counts: Record<string, number> = {};
  const totals: Record<string, number> = {};
  for (const d of devices) if (!realName(d, saved[keyOf(d)])) totals[KIND_NAME[d.kind]] = (totals[KIND_NAME[d.kind]] ?? 0) + 1;
  for (const d of [...devices].sort((a, b) => ipNum(a.ip) - ipNum(b.ip))) {
    const real = realName(d, saved[keyOf(d)]);
    if (real) {
      d.label = real;
      continue;
    }
    const base = KIND_NAME[d.kind];
    counts[base] = (counts[base] ?? 0) + 1;
    d.label = totals[base] > 1 ? `${base} ${counts[base]}` : base;
  }
}

/** Whether each device is on the network right now, in live mode. */
export function usePresence() {
  const lv = useLive();
  return lv.status !== "off" ? lv.state?.presence : undefined;
}

/* ───────────── Networks and the trust map */

/** Where each device sits now: what you chose, what the scan said, or the main network; with the "move every gadget" what-if applied. */
export function useZones(devices: DeviceReport[]) {
  const chosen = chosenZones.use();
  const isolate = isolation.use();
  const zones = useMemo(() => (isolate ? isolateGadgets(devices, chosen) : chosen), [devices, chosen, isolate]);
  return {
    zones,
    /** What you chose, without the what-if. */
    chosen,
    isolate,
    setIsolate: (v: boolean) => isolation.set(v),
    setZone(key: string, z: Zone | null) {
      const next = { ...chosenZones.get() };
      if (z) next[key] = z;
      else delete next[key];
      chosenZones.set(next);
    },
  };
}
export { ZONE_NAME, ringOf };

/** The home's score, with problems you've ticked off and the networks you've chosen. */
export function useHardening(report: Report, zones: Record<string, Zone>): Hardening {
  const done = useDone();
  return useMemo(() => hardening(report, (k: string | undefined, i: Issue) => !!done[issueKey(k, i)], zones), [report, done, zones]);
}

export function displayName(d: DeviceReport, saved?: { name?: string }) {
  return saved?.name?.trim() || d.label || d.details?.name || d.hostname?.replace(/\.(home|lan|local|localdomain)$/i, "") || (d.kind !== "unknown" ? KIND_NAME[d.kind] : undefined) || d.vendor || d.ip;
}

/** A short, plain-English line of what a device is busy with, from the services it answers on. */
const DOING: [number[], string][] = [
  [[554, 8554, 8000], "streaming video"],
  [[80, 443, 8080, 8443], "serving a web page"],
  [[9100, 515, 631], "ready to print"],
  [[445, 139, 2049, 21], "sharing files"],
  [[1883, 8883, 6668, 5683], "smart-home control"],
  [[22, 23, 2323, 3389, 5900], "remote control"],
  [[5000, 5001, 8123], "running a web app"],
  [[137, 138, 5353, 1900], "announcing itself"],
  [[53], "answering name lookups"],
  [[3306, 5432, 6379, 27017], "running a database"],
];
export function activity(d: DeviceReport): string {
  const ports = new Set(d.ports.map((p) => p.port));
  const found = DOING.filter(([ps]) => ps.some((p) => ports.has(p))).map(([, t]) => t);
  if (!found.length) return d.ports.length ? "answering quietly" : "keeping to itself";
  return found.slice(0, 2).join(", ");
}

/** The same device in every scan of the same home, oldest first. */
export function useHistory(d: { mac?: string; ip: string }) {
  const scans = useScans();
  const { now } = useHome();
  return [...scans, ...(now.id === "live" ? [now] : [])]
    .filter((s) => !!s.demo === !!now.demo)
    .sort((a, b) => a.scan.at.localeCompare(b.scan.at))
    .map((s) => ({ scan: s, device: s.scan.devices.find((x) => keyOf(x) === keyOf(d)) }));
}

export { gradeOf, scoreOf };
