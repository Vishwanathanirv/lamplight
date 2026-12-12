import { readFileSync } from "node:fs";
import path from "node:path";
import { beforeAll, describe, expect, it } from "vitest";
import {
  analyse,
  blastRadius,
  brandOf,
  compareReports,
  csvCell,
  firewall,
  hardening,
  isolateGadgets,
  isRandomMac,
  keyOf,
  parseAny,
  parseDhcp,
  parseNmap,
  parseScanJson,
  redactMac,
  ringOf,
  routerSteps,
  SCENARIOS,
  ScanError,
  setOui,
  toCsv,
  toMarkdown,
  type Device,
  type Zone,
} from "../src";

beforeAll(() => setOui(JSON.parse(readFileSync(path.join(__dirname, "../data/oui.json"), "utf8"))));

const scenario = (id: string) => SCENARIOS.find((s) => s.id === id)!;
const report = (id: string) => analyse(scenario(id).scan);
const ids = (id: string, ip: string) => report(id).devices.find((d) => d.ip === ip)!.issues.map((i) => i.id);

describe("hostile scan files are refused fast and never read", () => {
  const evil = (body: string) => `<?xml version="1.0"?>${body}<nmaprun></nmaprun>`;
  const timeOf = (f: () => unknown) => {
    const t = performance.now();
    try {
      f();
    } catch (e) {
      return { ms: performance.now() - t, error: e as ScanError };
    }
    throw new Error("was read");
  };

  it("rejects entity definitions (the XXE and billion-laughs tricks) in under 5 ms", () => {
    const xxe = evil(`<!DOCTYPE nmaprun [<!ENTITY x SYSTEM "file:///etc/passwd">]>`);
    const laughs = evil(`<!DOCTYPE lolz [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">]>`);
    for (const x of [xxe, laughs]) {
      const r = timeOf(() => parseNmap(x));
      expect(r.error.code).toBe("unsafe");
      expect(r.ms).toBeLessThan(5);
    }
  });

  it("rejects external DOCTYPEs, deep nesting and oversized files in under 5 ms", () => {
    expect(timeOf(() => parseNmap(evil(`<!DOCTYPE nmaprun SYSTEM "http://example.invalid/x.dtd">`))).error.code).toBe("unsafe");
    const nested = "<a>".repeat(200000);
    const huge = "<".repeat(25 * 1024 * 1024);
    // Strings built with repeat() are flattened on first use; a file read from disk arrives flat. Warm both up first.
    for (const s of [nested, huge]) s.includes("zzz");
    for (const f of [() => parseNmap(nested), () => parseAny(huge)]) timeOf(f);
    const deep = timeOf(() => parseNmap(nested));
    expect(deep.error.code).toBe("too-deep");
    expect(deep.ms).toBeLessThan(5);
    const big = timeOf(() => parseAny(huge));
    expect(big.error.code).toBe("too-big");
    expect(big.ms).toBeLessThan(5);
  });

  it("still reads a plain DOCTYPE, which real nmap output has", () => {
    expect(parseNmap(`<?xml version="1.0"?><!DOCTYPE nmaprun><nmaprun args="nmap 10.0.0.0/24"></nmaprun>`).devices).toEqual([]);
  });

  it("rebuilds scan JSON field by field and drops anything odd", () => {
    const s = parseScanJson(JSON.stringify({ devices: [{ ip: "192.168.1.5", mac: "aa:bb:cc:dd:ee:ff", ports: [{ port: 80 }, { port: 99999 }, { port: "x" }], hostname: "x".repeat(5000), zone: "evil", __proto__: { admin: true } }, { ip: "javascript:alert(1)" }, { ip: 5 }] }));
    expect(s.devices).toHaveLength(1);
    expect(s.devices[0].ports.map((p) => p.port)).toEqual([80]);
    expect(s.devices[0].hostname!.length).toBe(300);
    expect(s.devices[0].zone).toBeUndefined();
    expect(s.devices[0].mac).toBe("AA:BB:CC:DD:EE:FF");
    expect(({} as Record<string, unknown>).admin).toBeUndefined();
    expect(() => parseScanJson("{}")).toThrow(ScanError);
    expect(() => parseScanJson(JSON.stringify({ devices: Array.from({ length: 5000 }, (_, i) => ({ ip: `10.0.${i >> 8}.${i & 255}` })) }))).toThrow(/not a home network/);
  });

  it("reads router lease lists: dnsmasq and ISC", () => {
    const dns = parseAny("1735689600 aa:bb:cc:11:22:33 192.168.1.23 pixel-8 01:aa:bb:cc:11:22:33\n1735689600 de:ad:be:ef:00:01 192.168.1.24 * *");
    expect(dns.devices.map((d) => [d.ip, d.hostname])).toEqual([["192.168.1.23", "pixel-8"], ["192.168.1.24", undefined]]);
    const isc = parseDhcp(`lease 192.168.1.9 {\n  hardware ethernet 00:11:22:33:44:55;\n  client-hostname "printer";\n}`);
    expect(isc.devices[0]).toMatchObject({ ip: "192.168.1.9", mac: "00:11:22:33:44:55", hostname: "printer" });
    expect(() => parseDhcp("nothing here")).toThrow(/No leases/);
  });
});

describe("private Wi-Fi addresses are normal, not intruders", () => {
  it("spots the locally administered bit on x2, x6, xA and xE", () => {
    for (const m of ["02:11:22:33:44:55", "16:11:22:33:44:55", "5A:11:22:33:44:55", "DE:11:22:33:44:55"]) expect(isRandomMac(m)).toBe(true);
    for (const m of ["00:11:22:33:44:55", "50:C7:BF:3A:91:0E"]) expect(isRandomMac(m)).toBe(false);
  });

  it("gives such a device an informational note, never a warning or the word spoof", () => {
    const d = report("dev").devices.find((x) => x.ip === "192.168.1.31")!;
    expect(d.privateMac).toBe(true);
    const note = d.issues.find((i) => i.id === "private-mac")!;
    expect(note.severity).toBe("info");
    expect(`${note.title} ${note.why}`).not.toMatch(/spoof|intruder|rogue|suspicious/i);
    expect(d.issues.some((i) => i.id === "unknown")).toBe(false);
  });

  it("names a private-address phone from its hostname instead of calling it unknown", () => {
    const d = report("dev").devices.find((x) => x.ip === "192.168.1.30")!;
    expect(d.kind).toBe("phone");
    expect(d.issues).toEqual([]);
  });
});

describe("developer machines left open", () => {
  it("catches Docker, Ollama, Jupyter, Redis, Postgres and SSH on a laptop", () => {
    expect(ids("dev", "192.168.1.20")).toEqual(expect.arrayContaining(["ollama", "database", "jupyter", "ssh-computer"]));
    expect(ids("dev", "192.168.1.21")).toEqual(expect.arrayContaining(["docker-api", "database", "ssh-computer"]));
    const sev = (ip: string, id: string) => report("dev").devices.find((d) => d.ip === ip)!.issues.find((i) => i.id === id)!.severity;
    expect(sev("192.168.1.21", "docker-api")).toBe("critical");
    expect(sev("192.168.1.20", "ollama")).toBe("high");
    expect(sev("192.168.1.20", "database")).toBe("high");
  });

  it("gives copyable firewall commands for ufw, nftables and macOS pf, and refuses a bad port", () => {
    const f = firewall(11434)!;
    expect(f.ufw).toContain("sudo ufw deny in proto tcp to any port 11434");
    expect(f.nft).toContain('iifname != "lo" tcp dport 11434 drop');
    expect(f.pf).toContain("block drop in quick on ! lo0 proto tcp from any to any port 11434");
    expect(f.win).toContain('netsh advfirewall firewall add rule name="Lamplight block 11434" dir=in action=block protocol=TCP localport=11434');
    expect(f.win).toContain("delete rule");
    expect(f.ufw).toContain("sudo ufw enable");
    expect(f.nft).toContain("grep -q");
    expect(firewall(0)).toBeNull();
    expect(firewall(70000)).toBeNull();
    expect(firewall(80.5)).toBeNull();
  });
});

describe("blast radius follows the network a device sits on", () => {
  const flat = () => report("flat");
  it("a camera on a flat network can reach the laptops and the storage", () => {
    const b = blastRadius(flat().devices, "192.168.1.30", {}, "192.168.1.1");
    expect(b.level).toBe("wide");
    expect(b.valuable).toEqual(expect.arrayContaining(["192.168.1.2", "192.168.1.10", "192.168.1.11", "192.168.1.12"]));
    expect(b.targets).not.toContain("192.168.1.1");
    expect(b.targets).not.toContain("192.168.1.30");
  });

  it("the same camera on its own network reaches no computer, phone or storage", () => {
    const r = flat();
    const zones: Record<string, Zone> = { [keyOf(r.devices.find((d) => d.ip === "192.168.1.30")!)]: "iot" };
    const b = blastRadius(r.devices, "192.168.1.30", zones, "192.168.1.1");
    expect(b.valuable).toEqual([]);
    expect(b.isolated).toBe(true);
    expect(b.targets).toEqual([]);
  });

  it("isolating every gadget makes every gadget harmless to your own devices", () => {
    const r = flat();
    const zones = isolateGadgets(r.devices, {});
    for (const ip of ["192.168.1.22", "192.168.1.30", "192.168.1.40", "192.168.1.50"]) expect(blastRadius(r.devices, ip, zones, "192.168.1.1").valuable).toEqual([]);
    // Your own laptop can still reach the printer, so printing keeps working.
    expect(blastRadius(r.devices, "192.168.1.10", zones, "192.168.1.1").targets).toContain("192.168.1.40");
  });

  it("guest devices can reach nothing, and guests are not reachable from the main network", () => {
    const r = report("segmented");
    expect(blastRadius(r.devices, "192.168.30.30", {}, "192.168.1.1").targets).toEqual([]);
    for (const ip of ["192.168.20.20", "192.168.20.21", "192.168.20.22", "192.168.20.23"]) expect(blastRadius(r.devices, ip, {}, "192.168.1.1").valuable).toEqual([]);
    expect(blastRadius(r.devices, "192.168.1.10", {}, "192.168.1.1").targets).not.toContain("192.168.30.30");
  });

  it("puts devices on rings: yours, gadgets, and the ones you still have to identify", () => {
    const r = flat();
    const ring = (ip: string, isNew = false) => ringOf(r.devices.find((d) => d.ip === ip)!, isNew);
    expect([ring("192.168.1.1"), ring("192.168.1.10"), ring("192.168.1.2"), ring("192.168.1.30"), ring("192.168.1.77")]).toEqual([0, 1, 1, 2, 3]);
    expect(ring("192.168.1.10", true)).toBe(3);
  });
});

describe("the hardening score and the blast radius move together", () => {
  const none = () => false;
  it("ticking a problem off raises the score by exactly its cost and lowers the open count", () => {
    const s = scenario("segmented").scan;
    const r = analyse({ ...s, devices: [...s.devices, { ip: "192.168.1.99", mac: "00:0C:29:11:22:33", hostname: "old-box", ports: [{ port: 23, proto: "tcp" }] }] });
    const base = hardening(r, none);
    const box = r.devices.find((d) => d.ip === "192.168.1.99")!;
    expect(base.score).toBe(60);
    const after = hardening(r, (k, i) => k === keyOf(box) && i.id === "telnet");
    expect(after.score).toBe(100);
    expect(after.open).toBe(base.open - 1);
    expect(base.tier["192.168.1.99"]).toBe("critical");
    expect(after.tier["192.168.1.99"]).toBe(null);
    expect(hardening(r, none)).toEqual(base);
  });

  it("moving the gadgets to their own network clears the exposure and the shared-network advice", () => {
    const r = report("flat");
    const before = hardening(r, none);
    expect(before.exposure.worst).toBeGreaterThan(0);
    expect(r.network.some((i) => i.id === "guest-network")).toBe(true);
    const after = hardening(r, none, isolateGadgets(r.devices, {}));
    expect(after.exposure.worst).toBe(0);
    expect(after.open).toBe(before.open - 1);
    expect(after.score).toBeGreaterThanOrEqual(before.score);
  });

  it("a hardened network scores 100 with nothing open", () => {
    const h = hardening(report("segmented"), none);
    expect(h.score).toBe(100);
    expect(h.grade).toBe("A");
    expect(h.open).toBe(0);
  });
});

describe("the three simulated networks", () => {
  it("flat: finds the open camera, the UPnP door to it, the printer, Telnet and the unknown newcomer", () => {
    const r = report("flat");
    expect(ids("flat", "192.168.1.30")).toEqual(expect.arrayContaining(["rtsp-open", "upnp-mapping"]));
    expect(ids("flat", "192.168.1.1")).toContain("upnp");
    expect(ids("flat", "192.168.1.40")).toContain("printer-raw");
    expect(ids("flat", "192.168.1.77")).toContain("telnet");
    expect(r.issues[0].severity).toBe("critical");
  });

  it("flat: last week to tonight shows the newcomer, the new printer port and the new doorway", () => {
    const s = scenario("flat");
    const c = compareReports(analyse(s.before!), analyse(s.scan));
    expect(c.appeared.map((i) => i.id)).toEqual(expect.arrayContaining(["telnet", "upnp-mapping", "printer-raw"]));
    expect(c.resolved).toEqual([]);
    const back = compareReports(analyse(s.scan), analyse(s.before!));
    expect(back.resolved.map((i) => i.id)).toEqual(expect.arrayContaining(["telnet", "upnp-mapping", "printer-raw"]));
  });

  it("segmented: no false alarms on a hardened network", () => {
    const r = report("segmented");
    expect(r.issues.filter((i) => i.severity !== "info")).toEqual([]);
    expect(r.devices.every((d) => d.kind !== "unknown")).toBe(true);
  });
});

describe("fix guides", () => {
  it("opens the right router and names the menu, with a note that menus change", () => {
    expect(brandOf({ vendor: "TP-LINK" })).toBe("tplink");
    expect(brandOf({ hostname: "airtel-xstream" })).toBe("airtel");
    expect(brandOf({ details: { maker: "JioFiber ONT" } })).toBe("jio");
    expect(brandOf({ vendor: "Ubiquiti Networks" })).toBe("unifi");
    expect(brandOf({ vendor: "Zyxel" })).toBe("other");
    const s = routerSteps("asus", "upnp").join(" ");
    expect(s).toContain("router.asus.com");
    expect(s).toContain("Enable UPnP");
    expect(s).toMatch(/Menu names change/);
  });
});

describe("exports keep people's identifiers private and spreadsheets safe", () => {
  const flat = () => report("flat");
  it("hides hardware addresses and device names when asked, and keeps the maker part", () => {
    const r = flat();
    const csv = toCsv(r, { redact: true });
    const md = toMarkdown(r, { redact: true });
    for (const d of r.devices) {
      if (d.mac) {
        expect(csv).not.toContain(d.mac);
        expect(md).not.toContain(d.mac);
      }
    }
    for (const name of ["porch-cam", "work-laptop", "macbook-air", "hp-laserjet", "smart-plug", "diskstation"]) {
      expect(csv).not.toContain(name);
      expect(md).not.toContain(name);
    }
    expect(csv).toContain("18:80:25:XX:XX:XX");
    expect(redactMac("50:c7:bf:3a:91:0e")).toBe("50:C7:BF:XX:XX:XX");
  });

  it("shows them when not redacting, and marks ticked-off problems done", () => {
    const r = flat();
    const cam = r.devices.find((d) => d.ip === "192.168.1.30")!;
    const md = toMarkdown(r, { redact: false, fixed: (k, i) => k === keyOf(cam) && i.id === "rtsp-open" });
    expect(md).toContain("18:80:25:6E:03:9C");
    expect(md).toMatch(/- \[x\] \*\*Camera video plays without a password/);
  });

  it("neutralises spreadsheet formulas in every cell", () => {
    for (const bad of ["=1+1", "+cmd", "-2", "@SUM(A1)", "\tx", "\rx"]) expect(csvCell(bad).replace(/^"/, "").startsWith("'")).toBe(true);
    expect(csvCell("plain")).toBe("plain");
    expect(csvCell('a,"b"')).toBe('"a,""b"""');
    const s = { ...scenario("flat").scan, devices: [{ ...scenario("flat").scan.devices[0], hostname: "=HYPERLINK(\"http://x\")" } as Device] };
    expect(toCsv(analyse(s), { redact: false }).split("\n").some((l) => l.startsWith("=") || l.includes(",=HYP"))).toBe(false);
  });
});

describe("review fixes", () => {
  it("reads a long run of unfinished comments in linear time, and refuses it", () => {
    const text = "<!--".repeat(200000);
    const t = performance.now();
    expect(() => parseNmap(text)).toThrow(/cut off/);
    expect(performance.now() - t).toBeLessThan(500);
  });

  it("rebuilds the details of a scan file, so odd shapes can't reach the checks", () => {
    const scan = parseScanJson(JSON.stringify({ devices: [{ ip: "10.0.0.2", details: { web: "x", tls: 5, services: "z" } }], internet: { mappings: {}, wifi: 3 } }));
    expect(() => analyse(scan)).not.toThrow();
    expect(scan.devices[0].details?.web).toEqual([]);
  });

  it("does not turn a huge character reference into a crash", () => {
    const xml = '<nmaprun><host><status state="up"/><address addr="10.0.0.3" addrtype="ipv4"/><hostnames><hostname name="a&#x110000;b"/></hostnames></host></nmaprun>';
    expect(parseNmap(xml).devices[0].hostname).toContain("a");
  });

  it("keeps a main-network device able to reach another on a wider range", () => {
    const r = analyse({ at: "2026-01-01T00:00:00Z", source: "lamplight", gateway: "192.168.0.1", devices: [{ ip: "192.168.0.1", hostname: "router", ports: [{ port: 80, proto: "tcp" }] }, { ip: "192.168.0.30", hostname: "cam", vendor: "Hikvision", ports: [{ port: 554, proto: "tcp" }] }, { ip: "192.168.1.10", hostname: "laptop", os: "Windows 11", ports: [] }] });
    expect(blastRadius(r.devices, "192.168.0.30", {}, "192.168.0.1").targets).toContain("192.168.1.10");
  });

  it("hides names that came from the scan, even inside the written advice", () => {
    const scan = { at: "2026-01-01T00:00:00Z", source: "lamplight" as const, gateway: "192.168.1.1", devices: [{ ip: "192.168.1.1", hostname: "router", ports: [] }, { ip: "192.168.1.9", hostname: "dads-nas", vendor: "Synology", ports: [{ port: 5000, proto: "tcp" as const }, { port: 23, proto: "tcp" as const }], details: { web: [{ port: 5000, title: "Dad's NAS", login: true }] } }] };
    const r = analyse(scan);
    const md = toMarkdown(r, { redact: true });
    const csv = toCsv(r, { redact: true });
    expect(md).not.toMatch(/dads-nas|Dad's NAS/i);
    expect(csv).not.toMatch(/dads-nas|Dad's NAS/i);
  });

  it("makes firewall commands that do not pile up, and turn ufw on", () => {
    const f = firewall(6379)!;
    expect(f.ufw).toContain("ufw enable");
    expect(f.pf).toContain("grep -q");
  });
});
