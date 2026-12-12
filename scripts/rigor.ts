/**
 * `npm run rigor` measures the engine and writes apps/web/src/rigor.json, which the /rigor page
 * shows. Every number on that page comes from this run. The device profiles and the hardened
 * networks are written by hand and are simulated; they show how the engine handles clear cases,
 * not how it fares on every real home.
 */
import { readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { analyse, blastRadius, compare, isolateGadgets, parseAny, parseNmap, parseScanJson, ScanError, SCENARIOS, setOui, toNmapXml, type Device, type Kind, type Scan } from "../packages/core/src";
import { DEFAULT_PORTS, hostsIn } from "../packages/scanner/src/net";

const root = path.resolve(fileURLToPath(new URL("..", import.meta.url)));
setOui(JSON.parse(readFileSync(path.join(root, "packages/core/data/oui.json"), "utf8")));

const median = (xs: number[]) => [...xs].sort((a, b) => a - b)[Math.floor(xs.length / 2)];
const time = (f: () => void, runs = 9) => {
  f();
  return median(Array.from({ length: runs }, () => {
    const t = performance.now();
    f();
    return performance.now() - t;
  }));
};
const r2 = (n: number) => Math.round(n * 100) / 100;

/* ───────────── 1. Device profiles: what each device looks like to a scan, and what it really is. */

type P = { n: string; kind: Kind; vendor?: string; host?: string; mac?: string; os?: string; ports?: number[]; hints?: string[]; services?: string[]; model?: string };
const RAND = (b: string) => `${b}:3F:12:9B:C0:44`; // first octet has the locally administered bit set
const PROFILES: P[] = [
  // Routers (the gateway is marked separately, as a real scan does)
  { n: "TP-Link Archer", kind: "router", vendor: "TP-LINK", host: "router", ports: [80, 1900] },
  { n: "Netgear Nighthawk", kind: "router", vendor: "NETGEAR", host: "routerlogin", ports: [80] },
  { n: "ASUS RT-AX", kind: "router", vendor: "ASUSTek Computer", host: "router.asus", ports: [80, 8443] },
  { n: "UniFi gateway", kind: "router", vendor: "Ubiquiti Networks", host: "udm", ports: [443] },
  { n: "FRITZ!Box", kind: "router", vendor: "AVM Audiovisuelles Marketing", host: "fritz.box", ports: [80, 443, 53] },
  { n: "Airtel Xstream box", kind: "router", vendor: "Sagemcom Broadband", host: "airtel-xstream", ports: [80] },
  { n: "JioFiber gateway", kind: "router", vendor: "Jio", host: "jiofiber", ports: [80] },
  { n: "MikroTik", kind: "router", vendor: "Routerboard.com", host: "mikrotik", ports: [80, 22, 53] },
  // Cameras
  { n: "Hikvision", kind: "camera", vendor: "Hangzhou Hikvision Digital Technology", host: "ds-2cd", ports: [80, 554] },
  { n: "Dahua", kind: "camera", vendor: "Dahua Technology", host: "ipc-hfw", ports: [80, 554] },
  { n: "Reolink", kind: "camera", vendor: "Reolink", host: "garden-cam", ports: [443, 554] },
  { n: "Wyze", kind: "camera", vendor: "Wyze Labs", host: "wyze-cam", ports: [554] },
  { n: "Amcrest", kind: "camera", vendor: "Amcrest Technologies", host: "amcrest-ip", ports: [80, 554] },
  { n: "Foscam", kind: "camera", vendor: "Foscam Digital Technologies", host: "foscam-fi9", ports: [88, 554] },
  { n: "Eufy doorbell", kind: "camera", vendor: "Eufy", host: "eufy-doorbell", ports: [] },
  { n: "Camera with no name", kind: "camera", vendor: "Shenzhen Camera Co", ports: [554, 80], hints: ["webcam"] },
  // Speakers
  { n: "Sonos", kind: "speaker", vendor: "Sonos", host: "sonos-living-room", ports: [1400] },
  { n: "Echo", kind: "speaker", vendor: "Amazon Technologies", host: "echo-kitchen", ports: [8009] },
  { n: "HomePod", kind: "speaker", vendor: "Apple", host: "homepod", ports: [7000], services: ["_airplay._tcp", "_raop._tcp"] },
  { n: "Nest Mini", kind: "speaker", vendor: "Google", host: "google-home-mini", ports: [8008, 8009] },
  { n: "Bose", kind: "speaker", vendor: "Bose", host: "bose-soundtouch", ports: [8090] },
  // TVs and boxes
  { n: "Roku", kind: "tv", vendor: "Roku", host: "roku-ultra", ports: [] },
  { n: "Samsung TV", kind: "tv", vendor: "Samsung Electronics", host: "samsung-tv", ports: [8001], services: ["_airplay._tcp"] },
  { n: "LG TV", kind: "tv", vendor: "LG Electronics", host: "lgwebostv", ports: [3000] },
  { n: "Chromecast", kind: "tv", vendor: "Google", host: "chromecast", ports: [8008, 8009] },
  { n: "Fire TV", kind: "tv", vendor: "Amazon Technologies", host: "firetv-stick", ports: [8009], services: ["_amzn-wplay._tcp"] },
  { n: "Apple TV", kind: "tv", vendor: "Apple", host: "apple-tv", ports: [7000], services: ["_airplay._tcp", "_companion-link._tcp"] },
  { n: "Android TV box", kind: "tv", vendor: "Amlogic", host: "android-tv-box", ports: [5555], os: "Android 9" },
  // Printers
  { n: "HP LaserJet", kind: "printer", vendor: "Hewlett Packard", host: "hp-laserjet", ports: [80, 631, 9100] },
  { n: "Brother", kind: "printer", vendor: "Brother Industries", host: "brother-mfc", ports: [80, 631, 9100] },
  { n: "Epson", kind: "printer", vendor: "Seiko Epson", host: "epson-et", ports: [80, 631] },
  { n: "Canon", kind: "printer", vendor: "Canon", host: "canon-pixma", ports: [80, 631], services: ["_ipp._tcp"] },
  { n: "Xerox", kind: "printer", vendor: "Xerox", host: "xerox-b215", ports: [80, 443, 9100] },
  // Storage
  { n: "Synology", kind: "nas", vendor: "Synology", host: "diskstation", ports: [445, 5000, 5001] },
  { n: "QNAP", kind: "nas", vendor: "QNAP Systems", host: "qnap-ts", ports: [445, 8080] },
  { n: "WD My Cloud", kind: "nas", vendor: "Western Digital", host: "wdmycloud", ports: [80, 445] },
  { n: "TrueNAS box", kind: "nas", host: "truenas", ports: [445, 80, 22], vendor: "Supermicro" },
  // Consoles
  { n: "PlayStation 5", kind: "console", vendor: "Sony Interactive Entertainment", host: "ps5", ports: [] },
  { n: "Xbox", kind: "console", vendor: "Microsoft", host: "xbox-one", ports: [] },
  { n: "Switch", kind: "console", vendor: "Nintendo", host: "nintendo-switch", ports: [] },
  // Phones and tablets, many with private addresses
  { n: "iPhone (private address)", kind: "phone", mac: RAND("6A"), host: "iphone", ports: [62078] },
  { n: "iPad (private address)", kind: "phone", mac: RAND("9E"), host: "ipad", ports: [] },
  { n: "Pixel (private address)", kind: "phone", mac: RAND("BE"), host: "pixel-8" },
  { n: "Galaxy (private address)", kind: "phone", mac: RAND("DA"), host: "galaxy-s23" },
  { n: "OnePlus", kind: "phone", vendor: "OnePlus Technology", host: "oneplus-12" },
  { n: "Redmi", kind: "phone", vendor: "Xiaomi Communications", host: "redmi-note" },
  { n: "iPhone, real address", kind: "phone", vendor: "Apple", host: "iphone", ports: [62078] },
  // Computers
  { n: "MacBook", kind: "computer", vendor: "Apple", host: "macbook-air", os: "Apple macOS 14" },
  { n: "Dell Windows", kind: "computer", vendor: "Dell", host: "work-laptop", os: "Microsoft Windows 11", ports: [445, 135] },
  { n: "ThinkPad Linux", kind: "computer", vendor: "Lenovo", host: "thinkpad-x1", os: "Linux 6.8" },
  { n: "Ubuntu desktop", kind: "computer", vendor: "Intel Corporate", host: "ubuntu-dev", os: "Linux 6.8", ports: [22] },
  { n: "Raspberry Pi", kind: "computer", vendor: "Raspberry Pi Trading", host: "raspberrypi", ports: [22] },
  { n: "Home Assistant", kind: "computer", vendor: "Raspberry Pi Trading", host: "homeassistant", ports: [8123, 22] },
  { n: "Windows desktop", kind: "computer", vendor: "ASUSTek Computer", host: "desktop-4f2k", os: "Microsoft Windows 10", ports: [3389, 445] },
  { n: "Laptop with private address", kind: "computer", mac: RAND("5A"), host: "macbook-pro", os: "Apple macOS 14" },
  // Smart gadgets
  { n: "Tuya plug", kind: "smart", vendor: "Tuya Smart", host: "smart-plug", ports: [6668] },
  { n: "Shelly relay", kind: "smart", vendor: "Shelly", host: "shelly1", ports: [80] },
  { n: "ESP bulb", kind: "smart", vendor: "Espressif", host: "esp-garden-lights", ports: [80] },
  { n: "Philips Hue bridge", kind: "smart", vendor: "Philips Lighting", host: "philips-hue", ports: [80, 443], services: ["_hap._tcp"] },
  { n: "IKEA gateway", kind: "smart", vendor: "IKEA of Sweden", host: "ikea-tradfri", ports: [] },
  { n: "Roomba", kind: "smart", vendor: "iRobot", host: "roomba-980", ports: [8883] },
  { n: "Nest thermostat", kind: "smart", vendor: "Nest Labs", host: "nest-thermostat" },
  { n: "Sonoff switch", kind: "smart", vendor: "Itead", host: "sonoff-basic", ports: [8081] },
  { n: "Matter bulb", kind: "smart", host: "matter-bulb", services: ["_matter._tcp"], vendor: "Signify" },
  { n: "Smart kettle", kind: "smart", vendor: "Shenzhen Smart Co", host: "smart-kettle", ports: [6668] },
  // A few with fewer clues: the classifier should still not guess wildly
  { n: "HomeKit accessory, no name", kind: "smart", vendor: "Eve Systems", services: ["_hap._tcp"], ports: [] },
  { n: "Chromecast, no name", kind: "tv", vendor: "Google", ports: [8008, 8009] },
  { n: "Printer, vendor only", kind: "printer", vendor: "Kyocera", ports: [9100, 631] },
  { n: "NAS, vendor only", kind: "nas", vendor: "Synology", ports: [5000] },
];

const toDevice = (p: P, i: number, strip: "none" | "name"): Device => ({
  ip: `192.168.1.${10 + i}`,
  mac: p.mac ?? `00:1A:2B:${(i >> 8).toString(16).padStart(2, "0")}:${(i & 255).toString(16).padStart(2, "0")}:01`,
  vendor: p.vendor,
  hostname: strip === "name" ? undefined : p.host,
  os: p.os,
  hints: p.hints,
  ports: (p.ports ?? []).map((port) => ({ port, proto: "tcp" as const })),
  details: p.services || p.model ? { services: p.services, model: p.model } : undefined,
});

function classifyAll(strip: "none" | "name") {
  const devices = PROFILES.map((p, i) => toDevice(p, i, strip));
  const gw = "192.168.1.1";
  const routerIdx = PROFILES.map((p) => p.kind === "router");
  // Each router takes its own scan as the gateway, so it is judged the way a scan would see it.
  const out = PROFILES.map((p, i) => {
    const s = { at: "2026-01-01T00:00:00Z", source: "lamplight" as const, gateway: routerIdx[i] ? devices[i].ip : gw, devices: [devices[i]] };
    return { p, d: analyse(s).devices[0] };
  });
  return out;
}

const KINDS: Kind[] = ["router", "computer", "phone", "tv", "speaker", "camera", "printer", "nas", "console", "smart"];
function score(strip: "none" | "name") {
  const rows = classifyAll(strip);
  const per = KINDS.map((k) => {
    const truth = rows.filter((r) => r.p.kind === k).length;
    const said = rows.filter((r) => r.d.kind === k).length;
    const right = rows.filter((r) => r.p.kind === k && r.d.kind === k).length;
    return { kind: k, profiles: truth, recall: truth ? right / truth : 1, precision: said ? right / said : 1 };
  });
  const right = rows.filter((r) => r.p.kind === r.d.kind).length;
  const wrong = rows.filter((r) => r.p.kind !== r.d.kind).map((r) => ({ name: r.p.n, truth: r.p.kind, said: r.d.kind }));
  const unknown = rows.filter((r) => r.d.kind === "unknown").length;
  return { accuracy: right / rows.length, right, total: rows.length, unknown, per, wrong };
}
const full = score("none");
const noName = score("name");

// Private-address devices: are they ever warned about?
const priv = classifyAll("name").filter((r) => r.p.mac && /^[0-9A-F][26AE]/i.test(r.p.mac));
const privateWarned = priv.filter((r) => r.d.issues.some((i) => i.severity !== "info")).length;
const privateNamed = classifyAll("none").filter((r) => r.p.mac && /^[0-9A-F][26AE]/i.test(r.p.mac));
const privateCorrect = privateNamed.filter((r) => r.d.kind === r.p.kind).length;

/* ───────────── 2. Parser speed and hostile files */

const bigScan = (n: number): Scan => ({
  at: "2026-01-01T00:00:00Z",
  source: "nmap",
  network: "10.0.0.0/22",
  devices: Array.from({ length: n }, (_, i) => ({ ip: `10.0.${(i >> 8) & 3}.${(i & 255) || 1}`, mac: `00:1A:2B:${((i >> 8) & 255).toString(16).padStart(2, "0")}:${(i & 255).toString(16).padStart(2, "0")}:02`, vendor: "Synthetic", hostname: `host-${i}`, ports: [22, 80, 443, 445, 8080].map((port) => ({ port, proto: "tcp" as const, service: "svc", product: "Synthetic httpd", version: "1.0" })) })),
});
const speed = [100, 1000, 4000].map((n) => {
  const scan = bigScan(n);
  const xml = toNmapXml(scan.devices.map((d) => ({ ip: d.ip, mac: d.mac!, vendor: d.vendor!, host: d.hostname, ports: d.ports.map((p) => [p.port, p.service!, p.product, p.version] as [number, string, string, string]) })), new Date("2026-01-01T00:00:00Z"));
  const json = JSON.stringify(scan);
  const xmlMs = time(() => parseNmap(xml));
  const jsonMs = time(() => parseScanJson(json));
  return { hosts: n, xmlKB: Math.round(xml.length / 1024), xmlMs: r2(xmlMs), jsonKB: Math.round(json.length / 1024), jsonMs: r2(jsonMs), xmlMBs: r2(xml.length / 1048576 / (xmlMs / 1000)) };
});

const evil = (body: string) => `<?xml version="1.0"?>${body}<nmaprun></nmaprun>`;
const nested = "<a>".repeat(200000);
const huge = "<".repeat(25 * 1024 * 1024);
for (const s of [nested, huge]) s.includes("zzz");
const HOSTILE: [string, () => unknown][] = [
  ["Entity that reads a local file (XXE)", () => parseNmap(evil(`<!DOCTYPE nmaprun [<!ENTITY x SYSTEM "file:///etc/passwd">]>`))],
  ["Entity expansion bomb (billion laughs)", () => parseNmap(evil(`<!DOCTYPE l [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">]>`))],
  ["External DOCTYPE", () => parseNmap(evil(`<!DOCTYPE nmaprun SYSTEM "http://example.invalid/x.dtd">`))],
  ["200,000 levels of nesting", () => parseNmap(nested)],
  ["25 MB file", () => parseAny(huge)],
  ["JSON that isn't a scan", () => parseScanJson('{"hello":1}')],
  ["Broken JSON", () => parseScanJson("{")],
  ["5,000 devices in one scan", () => parseScanJson(JSON.stringify({ devices: Array.from({ length: 5000 }, (_, i) => ({ ip: `10.0.${i >> 8}.${i & 255}` })) }))],
];
const hostile = HOSTILE.map(([name, f]) => {
  let refused = false;
  let code = "";
  const ms = time(() => {
    try {
      f();
    } catch (e) {
      refused = true;
      code = e instanceof ScanError ? e.code : "error";
    }
  }, 15);
  return { name, refused, code, ms: r2(ms) };
});

/* ───────────── 3. Hardened networks: nothing should be flagged */

const dev = (ip: string, host: string, vendor: string | undefined, over: Partial<Device> = {}): Device => ({ ip, mac: over.mac ?? `F0:18:98:${ip.split(".").slice(2).map((n) => (+n).toString(16).padStart(2, "0")).join(":")}:01`, hostname: host, vendor, ports: [], ...over });
const net = (devices: Device[]): Scan => ({ at: "2026-01-01T00:00:00Z", source: "lamplight", gateway: "192.168.1.1", devices, internet: { wifi: { security: "WPA3-Personal" }, nxdomainHijack: false } });
const HARD: { name: string; scan: Scan }[] = [
  { name: "All-Apple home", scan: net([dev("192.168.1.1", "eero", "eero", { ports: [{ port: 443, proto: "tcp" }] }), dev("192.168.1.10", "macbook-pro", "Apple", { os: "Apple macOS 14" }), dev("192.168.1.11", "iphone", undefined, { mac: RAND("6A") }), dev("192.168.1.12", "ipad", undefined, { mac: RAND("9E") }), dev("192.168.1.13", "apple-tv", "Apple", { ports: [{ port: 7000, proto: "tcp" }] }), dev("192.168.1.14", "homepod", "Apple", { ports: [{ port: 7000, proto: "tcp" }] })]) },
  { name: "Linux workstation home", scan: net([dev("192.168.1.1", "udm", "Ubiquiti Networks", { ports: [{ port: 443, proto: "tcp" }] }), dev("192.168.1.10", "linux-workstation", "Lenovo", { os: "Linux 6.8" }), dev("192.168.1.11", "thinkpad", "Lenovo", { os: "Linux 6.8" }), dev("192.168.1.12", "pixel-8", undefined, { mac: RAND("BE") }), dev("192.168.1.13", "truenas", "Supermicro", { ports: [{ port: 443, proto: "tcp" }] })]) },
  { name: "Segmented network with separate gadget and guest networks", scan: SCENARIOS.find((s) => s.id === "segmented")!.scan },
];
const falseAlarms = HARD.map((h) => {
  const r = analyse(h.scan);
  return { name: h.name, devices: h.scan.devices.length, flagged: r.issues.filter((i) => i.severity !== "info").length };
});

/* ───────────── Planted problems: do the simulated networks' problems get found? */

const PLANTED: Record<string, string[]> = {
  flat: ["upnp", "upnp-mapping", "rtsp-open", "printer-raw", "telnet", "guest-network", "outdated", "router-ssh"],
  dev: ["docker-api", "ollama", "jupyter", "database", "ssh-computer", "private-mac"],
};
const planted = Object.entries(PLANTED).map(([id, want]) => {
  const r = analyse(SCENARIOS.find((s) => s.id === id)!.scan);
  const have = new Set(r.issues.map((i) => i.id));
  return { network: SCENARIOS.find((s) => s.id === id)!.name, expected: want.length, found: want.filter((w) => have.has(w)).length, missed: want.filter((w) => !have.has(w)) };
});

/* ───────────── 4. Known limits, each checked where it can be */

const flat = analyse(SCENARIOS[0].scan);
const withZones = isolateGadgets(flat.devices, {});
const sleepy = compare({ ...SCENARIOS[0].scan }, { ...SCENARIOS[0].scan, devices: SCENARIOS[0].scan.devices.filter((d) => d.ip !== "192.168.1.50") });
const reshuffled = compare(SCENARIOS[0].scan, { ...SCENARIOS[0].scan, devices: SCENARIOS[0].scan.devices.map((d) => (d.ip === "192.168.1.12" ? { ...d, mac: "6E:11:22:33:44:55" } : d)) });
const unlisted = analyse({ ...SCENARIOS[1].scan, devices: [{ ip: "192.168.1.60", mac: "00:1A:2B:00:00:09", hostname: "old-box", ports: [{ port: 12345, proto: "tcp", service: "telnetd" }] }] });
const oldSsh = analyse({ ...SCENARIOS[1].scan, devices: [{ ip: "192.168.1.61", mac: "00:1A:2B:00:00:0A", hostname: "old-nas", vendor: "Synology", ports: [{ port: 22, proto: "tcp", product: "OpenSSH", version: "7.4" }] }] });
const lim = (title: string, text: string, check?: { ok: boolean; how: string }) => ({ title, text, checked: !!check, ok: check?.ok, how: check?.how });
const LIMITS = [
  lim("A scan from a guest or isolated Wi-Fi sees almost nothing", "Access points can hide devices from each other (client isolation). Scan from the main network, or the scan will show only the router."),
  lim("A sleeping battery device looks like it left", "Sensors and some plugs sleep for hours. The comparison says \"left\" when a device was only asleep.", { ok: sleepy.some((c) => c.type === "left"), how: "A scan with one device missing is reported as that device leaving." }),
  lim("A private Wi-Fi address looks like a new device", "A phone that changes its address per network, or per month, shows as one device leaving and another joining.", { ok: reshuffled.some((c) => c.type === "joined") && reshuffled.some((c) => c.type === "left"), how: "The same phone with a new private address was reported as one that left and one that joined." }),
  lim("Only common ports are probed", `The scanner tries ${DEFAULT_PORTS.length} ports. A service on any other port is not seen.`, { ok: unlisted.issues.every((i) => i.id !== "telnet"), how: "Telnet on port 12345 raised no Telnet finding." }),
  lim("Blast radius assumes a usual router", "Gadget networks are assumed unable to start a connection to the main network, and guests to reach nothing. A router set up differently behaves differently. Check the firewall rules.", { ok: blastRadius(flat.devices, "192.168.1.30", withZones, "192.168.1.1").valuable.length === 0 && blastRadius(flat.devices, "192.168.1.10", withZones, "192.168.1.1").targets.includes("192.168.1.30"), how: "With gadgets moved aside they reach none of your devices, while your own laptop still reaches them." }),
  lim("Version-based findings are hints", "A version number can match a known hole even when the maker has patched it, and a hole missing from the short list is not a clean bill of health.", { ok: oldSsh.issues.every((i) => i.id !== "outdated"), how: "OpenSSH 7.4, which has older holes not in the short list, raised no finding." }),
  lim("Only private IPv4 networks are scanned", "The scanner refuses public addresses, ranges larger than a /22, link-local addresses and IPv6.", { ok: (() => { try { hostsIn("fd00::/64"); return false; } catch { return true; } })() && (() => { try { hostsIn("8.8.8.0/24"); return false; } catch { return true; } })(), how: "fd00::/64 and 8.8.8.0/24 were both refused." }),
];

const out = {
  profiles: { total: PROFILES.length, kinds: KINDS.length },
  fingerprint: { full, noName: { accuracy: noName.accuracy, right: noName.right, total: noName.total, unknown: noName.unknown }, privateAddress: { devices: priv.length, correctWithName: privateCorrect, warned: privateWarned } },
  speed,
  hostile,
  falseAlarms,
  planted,
  limits: LIMITS,
  ports: DEFAULT_PORTS.length,
};
writeFileSync(path.join(root, "apps/web/src/rigor.json"), JSON.stringify(out, null, 2) + "\n");
console.log(`profiles ${out.profiles.total}: accuracy ${(full.accuracy * 100).toFixed(1)}% (${full.right}/${full.total}); names removed ${(noName.accuracy * 100).toFixed(1)}%; unknown ${full.unknown}`);
for (const w of full.wrong) console.log("  wrong:", w.name, w.truth, "->", w.said);
console.log("private-address devices:", priv.length, "warned:", privateWarned, "correct with name:", privateCorrect);
console.log("speed", JSON.stringify(speed));
console.log("hostile", hostile.map((h) => `${h.name}: ${h.refused ? "refused" : "READ"} ${h.ms}ms`).join(" | "));
console.log("false alarms", JSON.stringify(falseAlarms));
console.log("planted", JSON.stringify(planted));
console.log("limits", LIMITS.map((l) => (l.checked ? (l.ok ? "ok" : "FAIL") : "n/a")).join(","));
