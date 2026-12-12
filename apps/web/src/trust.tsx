import { ringOf, SEVERITY_RANK, type Blast, type DeviceReport, type Ring, type Severity, type Zone } from "@lamplight/core";
import { ICON, toneOf } from "./icons";
import { displayName, keyOf, usePlaces } from "./lib";

/** The map is drawn on a 900 by 900 board with the router in the middle and three rings around it. */
export const W = 900;
export const H = 900;
const C = W / 2;
const RADIUS: Record<Exclude<Ring, 0>, number> = { 1: 150, 2: 275, 3: 395 };
/** The upper-left slice is kept free so the ring names have room. */
const GAP_CENTRE = 225;
const GAP = 24;

export type Spot = { d: DeviceReport; x: number; y: number; ring: Ring };

const rad = (deg: number) => (deg * Math.PI) / 180;

/** Puts each device on its ring, grouped by type, spread evenly, with a stagger when a ring is crowded. */
export function layout(devices: DeviceReport[], isNew: (d: DeviceReport) => boolean): Spot[] {
  const rings = new Map<Ring, DeviceReport[]>();
  for (const d of devices) {
    const r = ringOf(d, isNew(d));
    rings.set(r, [...(rings.get(r) ?? []), d]);
  }
  const out: Spot[] = [];
  for (const [ring, list] of rings) {
    if (ring === 0) {
      list.forEach((d, i) => out.push({ d, ring, x: C + (i % 2 ? 1 : -1) * Math.ceil(i / 2) * 70, y: C }));
      continue;
    }
    const sorted = [...list].sort((a, b) => a.kind.localeCompare(b.kind) || a.ip.localeCompare(b.ip, undefined, { numeric: true }));
    const r = RADIUS[ring];
    const sweep = 360 - GAP * 2;
    const crowded = sorted.length > Math.floor((rad(sweep) * r) / 74);
    sorted.forEach((d, i) => {
      const a = GAP_CENTRE + GAP + (sweep * (i + 0.5)) / sorted.length;
      const rr = r + (crowded ? (i % 2 ? 24 : -24) : 0);
      out.push({ d, ring, x: C + rr * Math.cos(rad(a)), y: C + rr * Math.sin(rad(a)) });
    });
  }
  return out;
}

const RING_TITLE: Record<Exclude<Ring, 0>, string> = { 1: "Your devices", 2: "Smart gadgets and shared devices", 3: "To identify" };

export function TrustMap({
  devices,
  selected,
  onSelect,
  isNew,
  worstOf,
  open,
  dim,
  away,
  zones,
  blast,
  mixed,
}: {
  devices: DeviceReport[];
  selected?: string;
  onSelect: (ip: string) => void;
  isNew: (d: DeviceReport) => boolean;
  worstOf: (d: DeviceReport) => Severity | null;
  open: (d: DeviceReport) => number;
  dim: (d: DeviceReport) => boolean;
  away: (d: DeviceReport) => boolean;
  zones: Record<string, Zone>;
  /** What the selected device could reach, when the overlay is on. */
  blast: Blast | null;
  /** Gadgets share a network with your own devices. */
  mixed: boolean;
}) {
  const places = usePlaces();
  const spots = layout(devices, isNew);
  const at = new Map(spots.map((s) => [s.d.ip, s]));
  const from = blast && at.get(blast.from);
  const reach = new Set(blast?.targets ?? []);
  const valuable = new Set(blast?.valuable ?? []);
  const router = spots.find((s) => s.ring === 0);

  return (
    <svg viewBox={`0 0 ${W} ${H}`} width={W} height={H} className="block select-none overflow-visible" role="group" aria-label={`Trust map with ${devices.length} devices`}>
      {([3, 2, 1] as const).map((ring) => {
        const r = RADIUS[ring];
        const bad = ring === 2 && mixed;
        return (
          <g key={ring}>
            <circle cx={C} cy={C} r={r + 38} fill="var(--room)" stroke={bad ? "var(--risk)" : "var(--wall)"} strokeWidth={bad ? 1.6 : 1} strokeDasharray={ring === 3 ? "3 7" : undefined} opacity={ring === 3 ? 0.9 : 1} />
            <text x={C + (r + 38) * Math.cos(rad(GAP_CENTRE)) - 8} y={C + (r + 38) * Math.sin(rad(GAP_CENTRE)) + 14} textAnchor="end" className="maplabel" fontSize={15} fill={bad ? "var(--risk)" : "var(--label)"}>
              {RING_TITLE[ring]}
            </text>
            {ring === 2 && (
              <text x={C + (r + 38) * Math.cos(rad(GAP_CENTRE)) - 8} y={C + (r + 38) * Math.sin(rad(GAP_CENTRE)) + 32} textAnchor="end" className="maplabel" fontSize={12.5} fill={mixed ? "var(--risk)" : "var(--ok)"}>
                {mixed ? "on the same network as your devices" : "kept apart (assumed)"}
              </text>
            )}
          </g>
        );
      })}

      {/* Where trouble could spread from the chosen device. */}
      {from &&
        spots
          .filter((s) => reach.has(s.d.ip))
          .map((s) => (
            <path key={s.d.ip} d={`M${from.x} ${from.y}Q${(from.x + s.x) / 2 + (C - (from.x + s.x) / 2) * 0.35} ${(from.y + s.y) / 2 + (C - (from.y + s.y) / 2) * 0.35} ${s.x} ${s.y}`} fill="none" stroke={valuable.has(s.d.ip) ? "var(--risk)" : "var(--warn)"} strokeWidth={valuable.has(s.d.ip) ? 2.2 : 1.4} strokeDasharray={valuable.has(s.d.ip) ? undefined : "5 5"} opacity={0.85} data-reach={s.d.ip} />
          ))}

      {router && (
        <g transform={`translate(${C} ${C})`} aria-hidden>
          <text y={-62} textAnchor="middle" className="maplabel" fontSize={13} fill="var(--label)">
            The internet
          </text>
          <path d="M0 -56V-42" stroke="var(--wall)" strokeWidth={1.5} />
        </g>
      )}

      {spots.map(({ d, x, y }) => {
        const worst = worstOf(d);
        const count = open(d);
        const tone = toneOf(worst);
        const sel = selected === d.ip;
        const name = displayName(d, places[keyOf(d)]);
        const tag = places[keyOf(d)]?.tag;
        const zone = zones[keyOf(d)] ?? d.zone ?? "main";
        const blocked = !!blast && !sel && blast.from !== d.ip && !reach.has(d.ip) && d.kind !== "router";
        return (
          <g
            key={d.ip}
            transform={`translate(${x} ${y})`}
            className="cursor-pointer transition-opacity"
            opacity={dim(d) ? 0.18 : away(d) ? 0.42 : blocked ? 0.55 : 1}
            style={{ ["--tone" as string]: tone }}
            tabIndex={0}
            role="button"
            aria-pressed={sel}
            data-device={d.ip}
            data-ring={ringOf(d, isNew(d))}
            aria-label={`${name}, ${count ? `${count} to fix` : "fine"}${isNew(d) ? ", new" : ""}${away(d) ? ", away" : ""}${zone !== "main" ? `, on the ${zone === "iot" ? "gadget" : "guest"} network` : ""}`}
            onClick={() => onSelect(d.ip)}
            onKeyDown={(e) => (e.key === "Enter" || e.key === " ") && (e.preventDefault(), onSelect(d.ip))}
          >
            {isNew(d) && <circle r={22} fill="none" stroke="var(--accent)" strokeWidth={2} className="new-ring" />}
            {blast?.from === d.ip && <circle r={34} fill="none" stroke="var(--risk)" strokeWidth={1.6} strokeDasharray="3 5" />}
            {reach.has(d.ip) && <circle r={31} fill="none" stroke={valuable.has(d.ip) ? "var(--risk)" : "var(--warn)"} strokeWidth={1.6} />}
            <circle r={sel ? 27 : 24} fill="var(--panel)" stroke={tone} strokeWidth={sel ? 4 : 2.5} strokeDasharray={away(d) ? "4 4" : undefined} className={away(d) ? undefined : "lamp"} />
            <g transform="translate(-12 -12)">
              <path d={ICON[d.kind]} fill="none" stroke={worst && SEVERITY_RANK[worst] >= 2 ? tone : "var(--ink)"} strokeWidth={1.7} strokeLinecap="round" strokeLinejoin="round" />
            </g>
            {count > 0 && (
              <g transform="translate(17 -18)">
                <circle r={9} fill={tone} />
                <text textAnchor="middle" y={4} fontSize={11.5} fontWeight={700} fill="var(--panel)">
                  {count}
                </text>
              </g>
            )}
            {zone !== "main" && (
              <g transform="translate(-22 -19)">
                <rect x={-12} y={-8} width={zone === "iot" ? 24 : 34} height={14} rx={7} fill="var(--panel-2)" stroke="var(--ok)" strokeWidth={1} />
                <text x={zone === "iot" ? 0 : 5} y={3} textAnchor="middle" fontSize={9.5} fontWeight={700} fill="var(--ok)">
                  {zone === "iot" ? "IoT" : "Guest"}
                </text>
              </g>
            )}
            <text y={42} textAnchor="middle" className="maplabel" fontSize={12.5} fill="var(--ink)">
              {name.length > 14 ? `${name.slice(0, 13)}…` : name}
            </text>
            {tag && (
              <text y={56} textAnchor="middle" className="maplabel" fontSize={11} fill="var(--label)">
                {tag.length > 14 ? `${tag.slice(0, 13)}…` : tag}
              </text>
            )}
          </g>
        );
      })}
    </svg>
  );
}
