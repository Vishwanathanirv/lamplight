import type { Device, Port, Scan } from "./types";

/* ───────────── A tiny XML reader, enough for nmap's output (no DTDs, no namespaces). */

type El = { name: string; attrs: Record<string, string>; children: El[] };

/** A numeric character reference, or the text itself when the number is not a real character. */
function codePoint(e: string, whole: string): string {
  const n = e[1] === "x" || e[1] === "X" ? parseInt(e.slice(2), 16) : +e.slice(1);
  return Number.isInteger(n) && n >= 0 && n <= 0x10ffff ? String.fromCodePoint(n) : whole;
}

const ENT: Record<string, string> = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'" };
const unescape = (s: string) => s.replace(/&(#x[0-9a-f]+|#\d+|\w+);/gi, (m, e: string) => (e[0] === "#" ? codePoint(e, m) : (ENT[e] ?? m)));

/** A scan file we refuse to read, with a short code so the app can say why. */
export class ScanError extends Error {
  constructor(
    public code: "too-big" | "unsafe" | "too-deep" | "too-many" | "bad-json" | "not-a-scan" | "no-devices",
    message: string,
  ) {
    super(message);
    this.name = "ScanError";
  }
}

/** What a scan file may hold. A real home has tens of devices, so these are far above any honest file. */
export const LIMITS = { bytes: 8 * 1024 * 1024, elements: 150_000, depth: 48, devices: 4096, ports: 2048, text: 300, hints: 16 };

/** Refuses files that carry entity or external definitions (the XML tricks used to read files or blow up memory). */
function guardXml(xml: string) {
  if (xml.length > LIMITS.bytes) throw new ScanError("too-big", "This file is too large to be a home network scan.");
  if (xml.includes("<!") && (/<!ENTITY/i.test(xml) || /<!DOCTYPE[^>]*(\[|SYSTEM|PUBLIC)/i.test(xml))) throw new ScanError("unsafe", "This XML defines entities or loads outside files, which a scan never does. It was not read.");
}

const TAG = /<(\/?)([\w:.-]+)((?:\s+[\w:.-]+\s*=\s*(?:"[^"<]*"|'[^'<]*'))*)\s*(\/?)>/y;
const ATTR = /([\w:.-]+)\s*=\s*(?:"([^"<]*)"|'([^'<]*)')/g;

/**
 * Reads the XML in one pass, left to right. Comments, processing instructions, CDATA and the
 * DOCTYPE are skipped by looking for their end once; a missing end stops the read instead of
 * rescanning the rest of the file for every opener.
 */
export function parseXml(xml: string): El {
  guardXml(xml);
  const root: El = { name: "#root", attrs: {}, children: [] };
  const stack = [root];
  const unfinished = () => new ScanError("not-a-scan", "This XML is cut off or broken, so it was not read.");
  let count = 0;
  let i = xml.indexOf("<");
  while (i !== -1) {
    const skipTo = (end: string) => {
      const j = xml.indexOf(end, i + 1);
      if (j === -1) throw unfinished();
      i = xml.indexOf("<", j + end.length);
    };
    if (xml.startsWith("<!--", i)) skipTo("-->");
    else if (xml.startsWith("<?", i)) skipTo("?>");
    else if (xml.startsWith("<![CDATA[", i)) skipTo("]]>");
    else if (xml.startsWith("<!", i)) skipTo(">");
    else {
      TAG.lastIndex = i;
      const m = TAG.exec(xml);
      if (!m) {
        i = xml.indexOf("<", i + 1);
        continue;
      }
      i = xml.indexOf("<", TAG.lastIndex);
      const [, close, name, attrText, selfClose] = m;
      if (close) {
        // Pop to the matching element; tolerate sloppy nesting.
        const k = stack.map((e) => e.name).lastIndexOf(name);
        if (k > 0) stack.length = k;
        continue;
      }
      if (++count > LIMITS.elements) throw new ScanError("too-many", "This XML has far more elements than any scan. It was not read.");
      const attrs: Record<string, string> = {};
      for (const a of attrText.matchAll(ATTR)) attrs[a[1]] = unescape(a[2] ?? a[3] ?? "");
      const el: El = { name, attrs, children: [] };
      stack[stack.length - 1].children.push(el);
      if (!selfClose) {
        stack.push(el);
        if (stack.length > LIMITS.depth) throw new ScanError("too-deep", "This XML is nested far deeper than any scan. It was not read.");
      }
    }
  }
  return root;
}

const kids = (e: El | undefined, name: string) => e?.children.filter((c) => c.name === name) ?? [];
const kid = (e: El | undefined, name: string) => e?.children.find((c) => c.name === name);

/** Reads `nmap -oX` output: hosts that are up, their MAC and vendor, open ports and OS guesses. */
export function parseNmap(xml: string): Scan {
  const doc = parseXml(xml);
  const run = kid(doc, "nmaprun");
  if (!run) throw new Error("This isn't nmap XML. Save the scan with -oX scan.xml and try again.");
  const devices: Device[] = [];
  const hosts = kids(run, "host");
  if (hosts.length > LIMITS.devices) throw new ScanError("too-many", `This scan lists more than ${LIMITS.devices} hosts, which is not a home network.`);
  for (const h of hosts) {
    if (kid(h, "status")?.attrs.state === "down") continue;
    const addrs = kids(h, "address");
    const ip = addrs.find((a) => a.attrs.addrtype === "ipv4")?.attrs.addr ?? addrs.find((a) => a.attrs.addrtype === "ipv6")?.attrs.addr;
    // A scan file can come from anywhere; an "address" that isn't one never reaches a link.
    if (!ip || !isIp(ip)) continue;
    const macEl = addrs.find((a) => a.attrs.addrtype === "mac");
    const ports: Port[] = [];
    for (const p of kids(kid(h, "ports"), "port").slice(0, LIMITS.ports)) {
      if (kid(p, "state")?.attrs.state !== "open") continue;
      if (!(+p.attrs.portid >= 1 && +p.attrs.portid <= 65535)) continue;
      const svc = kid(p, "service");
      ports.push({
        port: +p.attrs.portid,
        proto: p.attrs.protocol === "udp" ? "udp" : "tcp",
        service: svc?.attrs.name,
        product: svc?.attrs.product,
        version: [svc?.attrs.version, svc?.attrs.extrainfo].filter(Boolean).join(" ") || undefined,
      });
    }
    const os = kids(kid(h, "os"), "osmatch")[0]?.attrs.name;
    const hostname = kids(kid(h, "hostnames"), "hostname")[0]?.attrs.name;
    const devtype = kids(kid(h, "ports"), "port")
      .map((p) => kid(p, "service")?.attrs.devicetype)
      .find(Boolean);
    devices.push({ ip, mac: macEl?.attrs.addr?.toUpperCase(), vendor: clean(macEl?.attrs.vendor), hostname: clean(hostname), os: clean(os), ports, hints: devtype ? [clean(devtype)!] : undefined });
  }
  const finished = kid(kid(run, "runstats"), "finished")?.attrs.time;
  const args = run.attrs.args ?? "";
  return { at: finished ? new Date(+finished * 1000).toISOString() : new Date().toISOString(), source: "nmap", network: args.match(/\b(\d+\.\d+\.\d+\.\d+\/\d+)\b/)?.[1], devices: devices.sort(byIp) };
}

/**
 * Reads an ARP table: Windows `arp -a`, macOS/Linux `arp -a` / `arp -an`, or Linux `ip neigh`.
 * This lists devices but not their open ports.
 */
export function parseArp(text: string): Scan {
  const seen = new Map<string, Device>();
  for (const line of text.split(/\r?\n/)) {
    const ip = line.match(/\b(\d{1,3}(?:\.\d{1,3}){3})\b/)?.[1];
    const mac = line.match(/\b([0-9a-f]{1,2}(?:[:-][0-9a-f]{1,2}){5})\b/i)?.[1];
    if (!ip || !isIpv4(ip) || !mac || /incomplete|FAILED/i.test(line)) continue;
    const norm = mac
      .split(/[:-]/)
      .map((b) => b.padStart(2, "0"))
      .join(":")
      .toUpperCase();
    if (norm === "FF:FF:FF:FF:FF:FF" || /^01:00:5E/.test(norm) || /^(224|239|255)\./.test(ip)) continue;
    const host = line.match(/^\s*([a-z0-9][\w.-]*)\s+\(/i)?.[1];
    seen.set(ip, { ip, mac: norm, hostname: host && host !== "?" ? host : undefined, ports: [] });
  }
  if (!seen.size) throw new Error("No devices found. Paste the output of arp -a (or ip neigh on Linux).");
  return { at: new Date().toISOString(), source: "arp", devices: [...seen.values()].sort(byIp) };
}

/** Reads any supported format: Lamplight scanner JSON, nmap XML or an ARP table. */
export function parseAny(text: string): Scan {
  if (text.length > LIMITS.bytes) throw new ScanError("too-big", "This file is too large to be a home network scan.");
  const t = text.trim();
  if (t.startsWith("{")) return parseScanJson(t);
  if (t.startsWith("<")) return parseNmap(t);
  if (/^lease\s+\d+\.\d+\.\d+\.\d+\s*\{/m.test(t) || /^\d{9,11}\s+[0-9a-f:]{17}\s+\d+\.\d+\.\d+\.\d+/im.test(t)) return parseDhcp(t);
  return parseArp(t);
}

const str = (v: unknown, max = LIMITS.text) => (typeof v === "string" && v.length ? v.slice(0, max) : undefined);
/** Caps length and drops control and direction-changing characters, so a name can't disguise itself or break a line. */
const clean = (v: string | undefined, max = LIMITS.text) => {
  if (!v) return undefined;
  let s = "";
  for (const ch of v) {
    const c = ch.codePointAt(0)!;
    const odd = c < 32 || c === 127 || c === 0x200e || c === 0x200f || (c >= 0x202a && c <= 0x202e) || (c >= 0x2066 && c <= 0x2069);
    s += odd ? " " : ch;
  }
  return s.trim().slice(0, max) || undefined;
};
const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
const num = (v: unknown) => (typeof v === "number" && Number.isFinite(v) ? v : undefined);
const portNo = (v: unknown) => (typeof v === "number" && Number.isInteger(v) && v >= 1 && v <= 65535 ? v : undefined);
const list = (v: unknown, max = 64): unknown[] => (Array.isArray(v) ? v.slice(0, max) : []);

/** What a device told the scanner about itself, rebuilt field by field so nothing odd gets through. */
function cleanDetails(v: unknown): Device["details"] {
  if (!isObj(v)) return undefined;
  const services = list(v.services, 32).map((s) => str(s, 80)).filter((s): s is string => !!s);
  const nb = isObj(v.netbios) ? str(v.netbios.name, 40) : undefined;
  const pr = isObj(v.probes) ? v.probes : undefined;
  const rtsp = pr && isObj(pr.rtsp) && typeof pr.rtsp.open === "boolean" ? { open: pr.rtsp.open, path: str(pr.rtsp.path, 200) } : undefined;
  return {
    name: str(v.name),
    model: str(v.model),
    maker: str(v.maker),
    services: services.length ? services : undefined,
    netbios: nb ? { name: nb, group: isObj(v.netbios) ? str(v.netbios.group, 40) : undefined } : undefined,
    web: list(v.web).flatMap((w) => {
      const port = isObj(w) ? portNo(w.port) : undefined;
      return isObj(w) && port ? [{ port, status: num(w.status), title: str(w.title), server: str(w.server), login: w.login === true }] : [];
    }),
    tls: list(v.tls).flatMap((w) => {
      const port = isObj(w) ? portNo(w.port) : undefined;
      return isObj(w) && port ? [{ port, subject: str(w.subject), issuer: str(w.issuer), expires: str(w.expires, 40), selfSigned: w.selfSigned === true }] : [];
    }),
    rtt: num(v.rtt),
    probes: pr ? { rtsp, ftpAnon: pr.ftpAnon === true ? true : undefined, smb1: pr.smb1 === true ? true : undefined } : undefined,
  };
}

/** The internet-side facts from the scanner, rebuilt the same way. */
function cleanInternet(v: unknown): Scan["internet"] {
  if (!isObj(v)) return undefined;
  const wifi = isObj(v.wifi) && str(v.wifi.security, 60) ? { ssid: str(v.wifi.ssid, 40), security: str(v.wifi.security, 60)! } : undefined;
  return {
    routerMs: num(v.routerMs),
    internetMs: num(v.internetMs),
    jitterMs: num(v.jitterMs),
    dnsMs: num(v.dnsMs),
    nxdomainHijack: v.nxdomainHijack === true ? true : undefined,
    externalIp: typeof v.externalIp === "string" && isIp(v.externalIp) ? v.externalIp : undefined,
    mappings: list(v.mappings, 256).flatMap((m) => {
      if (!isObj(m)) return [];
      const ext = portNo(m.externalPort);
      const int = portNo(m.internalPort);
      return ext && int && typeof m.client === "string" && isIp(m.client)
        ? [{ protocol: m.protocol === "UDP" ? ("UDP" as const) : ("TCP" as const), externalPort: ext, internalPort: int, client: m.client, description: str(m.description, 80), enabled: m.enabled === false ? false : undefined, lease: num(m.lease) }]
        : [];
    }),
    wifi,
  };
}

const MAC = /^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/i;

/**
 * Reads a Lamplight scan file. Every field is checked and rebuilt, so a file from anywhere can't
 * smuggle odd shapes, huge lists or script-looking addresses into the app.
 */
export function parseScanJson(text: string): Scan {
  let j: Record<string, unknown>;
  try {
    j = JSON.parse(text) as Record<string, unknown>;
  } catch {
    throw new ScanError("bad-json", "This looks like JSON but couldn't be read.");
  }
  if (!j || typeof j !== "object" || !Array.isArray(j.devices)) throw new ScanError("not-a-scan", "This JSON isn't a Lamplight scan (no devices list).");
  if (j.devices.length > LIMITS.devices) throw new ScanError("too-many", `This scan lists more than ${LIMITS.devices} devices, which is not a home network.`);
  const devices: Device[] = [];
  for (const raw of j.devices as Record<string, unknown>[]) {
    if (!raw || typeof raw !== "object" || typeof raw.ip !== "string" || !isIp(raw.ip)) continue;
    const ports: Port[] = [];
    for (const p of (Array.isArray(raw.ports) ? raw.ports : []).slice(0, LIMITS.ports) as Record<string, unknown>[]) {
      if (!p || typeof p.port !== "number" || !Number.isInteger(p.port) || p.port < 1 || p.port > 65535) continue;
      ports.push({ port: p.port, proto: p.proto === "udp" ? "udp" : "tcp", service: str(p.service), product: str(p.product), version: str(p.version), banner: str(p.banner) });
    }
    const mac = typeof raw.mac === "string" && MAC.test(raw.mac) ? raw.mac.toUpperCase() : undefined;
    const zone = raw.zone === "main" || raw.zone === "guest" || raw.zone === "iot" ? raw.zone : undefined;
    const hints = Array.isArray(raw.hints) ? raw.hints.map((h) => str(h)).filter((h): h is string => !!h).slice(0, LIMITS.hints) : undefined;
    const details = cleanDetails(raw.details);
    devices.push({ ip: raw.ip, mac, zone, vendor: str(raw.vendor), hostname: str(raw.hostname), os: str(raw.os), ports, hints, details });
  }
  const at = typeof j.at === "string" && !Number.isNaN(Date.parse(j.at)) ? j.at : new Date().toISOString();
  const source = j.source === "nmap" || j.source === "arp" ? j.source : "lamplight";
  const gateway = typeof j.gateway === "string" && isIp(j.gateway) ? j.gateway : undefined;
  const internet = cleanInternet(j.internet);
  return { at, source, network: str(j.network, 43), gateway, devices: devices.sort(byIp), internet };
}

/**
 * Reads a router's DHCP lease list: dnsmasq (OpenWrt and most home routers, one lease per line) or
 * the ISC dhcpd.leases file. It lists devices and their names but not their open ports.
 */
export function parseDhcp(text: string): Scan {
  const seen = new Map<string, Device>();
  const add = (ip: string | undefined, mac: string | undefined, host?: string) => {
    if (!ip || !isIpv4(ip) || !mac || !MAC.test(mac)) return;
    seen.set(ip, { ip, mac: mac.toUpperCase(), hostname: host && host !== "*" ? host.slice(0, LIMITS.text) : undefined, ports: [] });
  };
  for (const line of text.split(/\r?\n/)) {
    const m = line.match(/^\s*\d{9,11}\s+([0-9a-f:]{17})\s+(\d+\.\d+\.\d+\.\d+)\s+(\S+)/i);
    if (m) add(m[2], m[1], m[3]);
  }
  for (const m of text.matchAll(/lease\s+(\d+\.\d+\.\d+\.\d+)\s*\{([^}]*)\}/g)) {
    add(m[1], m[2].match(/hardware ethernet\s+([0-9a-f:]{17})/i)?.[1], m[2].match(/client-hostname\s+"([^"]*)"/i)?.[1]);
  }
  if (!seen.size) throw new ScanError("no-devices", "No leases found. Paste the lease list from your router (dnsmasq or dhcpd).");
  return { at: new Date().toISOString(), source: "arp", devices: [...seen.values()].sort(byIp) };
}

export const ipNum = (ip: string) => ip.split(".").reduce((n, o) => n * 256 + +o, 0);
export const byIp = (a: Device, b: Device) => ipNum(a.ip) - ipNum(b.ip);

/** A plain dotted IPv4 address, each part 0-255 (no host names, ports or paths hiding inside). */
export const isIpv4 = (ip: string) => /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/.test(ip);
/** An IP address a scan may contain: IPv4, or IPv6 written with hex digits and colons only. */
export const isIp = (ip: string) => isIpv4(ip) || (/^[0-9a-f:]{2,39}$/i.test(ip) && ip.includes(":"));

/** True for addresses that only exist inside a home or office network. */
export function isPrivate(ip: string) {
  if (!isIpv4(ip)) return false;
  const [a, b] = ip.split(".").map(Number);
  return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254);
}
