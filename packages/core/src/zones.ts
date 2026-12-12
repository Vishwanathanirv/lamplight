import type { DeviceReport, Report } from "./checks";
import type { Issue, Kind, Severity, Zone } from "./types";
import { SEVERITY_RANK } from "./types";

export const ZONE_NAME: Record<Zone, string> = { main: "Main network", guest: "Guest network", iot: "Gadget network" };

/** The three rings of the trust map. 0 is the router in the middle. */
export type Ring = 0 | 1 | 2 | 3;
export const RING_NAME: Record<Ring, string> = { 0: "Router", 1: "Your own devices", 2: "Smart gadgets and shared devices", 3: "Not identified, or new" };

/** Devices that hold your data or your accounts. */
export const PERSONAL: Kind[] = ["computer", "phone", "nas"];
const GADGETS: Kind[] = ["tv", "speaker", "camera", "printer", "console", "smart"];

export const keyOf = (d: { mac?: string; ip: string }) => d.mac?.toUpperCase() || d.ip;

/** Which ring a device belongs on: yours, a gadget, or something you still have to identify. */
export function ringOf(d: DeviceReport, isNew = false): Ring {
  if (d.kind === "router") return 0;
  if (isNew || d.kind === "unknown" || (d.confidence === "guess" && !d.hostname && !d.details?.name)) return 3;
  return PERSONAL.includes(d.kind) ? 1 : 2;
}

/** Where a device sits: what you chose, else what the scan says, else the main network. */
export const zoneOf = (d: DeviceReport, chosen: Record<string, Zone>): Zone => chosen[keyOf(d)] ?? d.zone ?? "main";

/** Moves every smart gadget, and anything not identified yet, to its own network: the one change that cuts the most lateral movement. */
export function isolateGadgets(devices: DeviceReport[], chosen: Record<string, Zone>): Record<string, Zone> {
  const next = { ...chosen };
  for (const d of devices) if ((GADGETS.includes(d.kind) || d.kind === "unknown") && zoneOf(d, chosen) === "main") next[keyOf(d)] = "iot";
  return next;
}

const subnet = (ip: string) => ip.split(".").slice(0, 3).join(".");

export type Blast = {
  from: string;
  /** Devices it could reach, by IP. The router is left out: everything reaches it. */
  targets: string[];
  /** Of those, the ones that hold your data or accounts (computers, phones, storage). */
  valuable: string[];
  /** Nothing else on the network can be reached. */
  isolated: boolean;
  level: "isolated" | "contained" | "wide";
};

/**
 * What an attacker who takes over one device can reach next. Rules, kept simple and stated in the app:
 * the main network reaches itself and the gadget network; the gadget network reaches itself only;
 * the guest network reaches nothing (guest devices are kept apart from each other too); a separate
 * subnet is treated as separate. Router firewalls can differ, so this is the usual home setup.
 */
export function blastRadius(devices: DeviceReport[], fromIp: string, chosen: Record<string, Zone> = {}, gateway?: string): Blast {
  const from = devices.find((d) => d.ip === fromIp);
  const out: Blast = { from: fromIp, targets: [], valuable: [], isolated: true, level: "isolated" };
  if (!from) return out;
  const fz = zoneOf(from, chosen);
  const gw = gateway ?? devices.find((d) => d.kind === "router")?.ip;
  for (const d of devices) {
    if (d.ip === from.ip || d.ip === gw || d.kind === "router") continue;
    const dz = zoneOf(d, chosen);
    let reach = false;
    if (fz === "main") reach = dz === "iot" || (dz === "main" && subnet(d.ip) === subnet(from.ip));
    else if (fz === "iot") reach = dz === "iot";
    if (reach) {
      out.targets.push(d.ip);
      if (PERSONAL.includes(d.kind)) out.valuable.push(d.ip);
    }
  }
  out.isolated = out.targets.length === 0;
  out.level = out.isolated ? "isolated" : out.valuable.length ? "wide" : "contained";
  return out;
}

/** How far trouble could spread overall: the most personal devices any one gadget could reach. */
export function homeExposure(devices: DeviceReport[], chosen: Record<string, Zone> = {}, gateway?: string): { worst: number; worstIp?: string; atRisk: number } {
  let worst = 0;
  let worstIp: string | undefined;
  let atRisk = 0;
  for (const d of devices) {
    if (!GADGETS.includes(d.kind) && d.kind !== "unknown") continue;
    const n = blastRadius(devices, d.ip, chosen, gateway).valuable.length;
    if (n) atRisk++;
    if (n > worst) {
      worst = n;
      worstIp = d.ip;
    }
  }
  return { worst, worstIp, atRisk };
}

/* ───────────── Hardening score */

/** 100 is nothing to fix; each open problem takes points off by how serious it is. */
export const SCORE_COST: Record<Severity, number> = { critical: 40, high: 25, medium: 12, low: 4, info: 0 };
export const scoreOf = (issues: { severity: Severity }[]) => Math.max(0, 100 - issues.reduce((n, i) => n + SCORE_COST[i.severity], 0));
export const gradeOf = (score: number) => (score >= 90 ? "A" : score >= 75 ? "B" : score >= 55 ? "C" : score >= 35 ? "D" : "F");

export type Hardening = {
  score: number;
  grade: string;
  open: number;
  /** Each device's worst problem still open, by IP. */
  tier: Record<string, Severity | null>;
  exposure: ReturnType<typeof homeExposure>;
  /** No gadget can reach any of your own devices, so the "gadgets share a network" advice no longer applies. */
  separated: boolean;
};

/**
 * The home's score from what is still open. `fixed` says which problems you have ticked off.
 * Moving gadgets to their own network counts as fixing the "gadgets share a network" advice, so
 * the score and the blast radius move together.
 */
export function hardening(report: Report, fixed: (deviceKey: string | undefined, i: Issue) => boolean, chosen: Record<string, Zone> = {}): Hardening {
  const exposure = homeExposure(report.devices, chosen, report.scan.gateway);
  const separated = exposure.worst === 0 && report.devices.some((d) => GADGETS.includes(d.kind));
  const open: Issue[] = [];
  const tier: Record<string, Severity | null> = {};
  for (const d of report.devices) {
    const left = d.issues.filter((i) => i.severity !== "info" && !fixed(keyOf(d), i));
    tier[d.ip] = left.reduce<Severity | null>((w, i) => (!w || SEVERITY_RANK[i.severity] > SEVERITY_RANK[w] ? i.severity : w), null);
    open.push(...left);
  }
  for (const i of report.network) if (i.severity !== "info" && !fixed(undefined, i) && !(i.id === "guest-network" && separated)) open.push(i);
  const score = scoreOf(open);
  return { score, grade: gradeOf(score), open: open.length, tier, exposure, separated };
}
