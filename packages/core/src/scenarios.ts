import type { Device, Details, Internet, Scan, Zone } from "./types";

/**
 * Three made-up networks, written by hand and clearly marked simulated. They go through the same
 * checks as a real scan. Maker prefixes are real; the rest of each address is invented, and the
 * public address is from the range reserved for documentation (203.0.113.0/24).
 */
export type Scenario = { id: string; name: string; blurb: string; scan: Scan; before?: Scan; lesson: string };

type P = [port: number, service?: string, product?: string, version?: string];
type H = { ip: string; mac: string; vendor?: string; host?: string; os?: string; ports?: P[]; zone?: Zone; details?: Details; hints?: string[] };

const build = (h: H): Device => ({
  ip: h.ip,
  mac: h.mac,
  vendor: h.vendor,
  hostname: h.host,
  os: h.os,
  zone: h.zone,
  hints: h.hints,
  details: h.details,
  ports: (h.ports ?? []).map(([port, service, product, version]) => ({ port, proto: "tcp" as const, service, product, version })),
});

const NET = (extra: Partial<Internet> = {}): Internet => ({ routerMs: 2, internetMs: 18, jitterMs: 3, dnsMs: 24, nxdomainHijack: false, externalIp: "203.0.113.24", wifi: { ssid: "Simulated", security: "WPA2-Personal" }, ...extra });

/* ───────────── 1. Flat shared Wi-Fi */

const FLAT: H[] = [
  { ip: "192.168.1.1", mac: "50:C7:BF:3A:91:0E", vendor: "TP-LINK", host: "router", ports: [[22, "ssh", "Dropbear sshd", "2014.63"], [80, "http", "TP-LINK router httpd"], [1900, "upnp", "MiniUPnPd", "2.2.1"]] },
  { ip: "192.168.1.2", mac: "00:11:32:8C:4D:21", vendor: "Synology", host: "diskstation", os: "Linux 4.4", ports: [[445, "microsoft-ds"], [5000, "http"], [5001, "https"]] },
  { ip: "192.168.1.10", mac: "10:65:30:A1:7C:02", vendor: "Dell", host: "work-laptop", os: "Microsoft Windows 11", ports: [[445, "microsoft-ds"]] },
  { ip: "192.168.1.11", mac: "14:98:77:5C:2B:90", vendor: "Apple", host: "macbook-air", os: "Apple macOS 14" },
  { ip: "192.168.1.12", mac: "6A:3F:12:9B:C0:44", host: "iphone", ports: [[62078, "iphone-sync"]] },
  { ip: "192.168.1.22", mac: "3C:5A:B4:2E:61:D8", vendor: "Google", host: "chromecast", ports: [[8008, "http"], [8009, "ajp13"]] },
  { ip: "192.168.1.30", mac: "18:80:25:6E:03:9C", vendor: "Hangzhou Hikvision Digital Technology", host: "porch-cam", hints: ["webcam"], ports: [[80, "http", "Hikvision IP camera httpd"], [554, "rtsp"]], details: { probes: { rtsp: { open: true, path: "/Streaming/Channels/101" } } } },
  { ip: "192.168.1.40", mac: "18:60:24:B3:6D:15", vendor: "Hewlett Packard", host: "hp-laserjet", hints: ["printer"], ports: [[80, "http", "HP LaserJet http config"], [631, "ipp"], [9100, "jetdirect"]] },
  { ip: "192.168.1.50", mac: "70:89:76:0C:2A:58", vendor: "Tuya Smart", host: "smart-plug", ports: [[6668, "unknown"]] },
];
const FLAT_NEW: H = { ip: "192.168.1.77", mac: "54:9C:6A:11:E7:40", vendor: "Shenzhen Bilian Electronic", os: "Linux 2.6.32 (embedded)", ports: [[23, "telnet", "BusyBox telnetd"]] };
const FLAT_BEFORE_PRINTER = (h: H): H => (h.ip === "192.168.1.40" ? { ...h, ports: h.ports!.filter(([p]) => p !== 9100) } : h);
const DOOR = { protocol: "TCP" as const, externalPort: 8554, internalPort: 554, client: "192.168.1.30", description: "Camera remote view", enabled: true };

/* ───────────── 2. Developer workstation on home or PG Wi-Fi */

const DEV: H[] = [
  { ip: "192.168.1.1", mac: "A4:2B:B0:11:6E:C3", vendor: "Sagemcom Broadband", host: "airtel-xstream", ports: [[80, "http"]] },
  { ip: "192.168.1.20", mac: "F0:18:98:4D:AA:21", vendor: "Apple", host: "dev-macbook", os: "Apple macOS 14", ports: [[22, "ssh", "OpenSSH", "9.6"], [6379, "redis", "Redis key-value store"], [8888, "http", "Jupyter Server"], [11434, "http", "Ollama"]] },
  { ip: "192.168.1.21", mac: "D8:BB:C1:07:55:E2", vendor: "Intel Corporate", host: "ubuntu-dev", os: "Linux 6.8", ports: [[22, "ssh", "OpenSSH", "9.6p1 Ubuntu 3ubuntu13"], [2375, "docker", "Docker daemon"], [5432, "postgresql", "PostgreSQL DB"]] },
  { ip: "192.168.1.30", mac: "BE:5D:2A:91:08:7C", host: "pixel-8" },
  { ip: "192.168.1.31", mac: "C2:40:9E:73:1B:F6" },
  { ip: "192.168.1.40", mac: "00:0E:7F:4A:92:3D", vendor: "Roku", host: "roku-ultra" },
  { ip: "192.168.1.50", mac: "30:05:5C:88:21:9A", vendor: "Brother Industries", host: "brother-printer", hints: ["printer"], ports: [[631, "ipp"], [9100, "jetdirect"]] },
];

/* ───────────── 3. Segmented and hardened */

const SEG: H[] = [
  { ip: "192.168.1.1", mac: "FC:EC:DA:3B:7A:10", vendor: "Ubiquiti Networks", host: "udm", ports: [[443, "https"]] },
  { ip: "192.168.1.5", mac: "00:11:32:55:C0:1B", vendor: "Synology", host: "diskstation", ports: [[5001, "https"]] },
  { ip: "192.168.1.10", mac: "F0:18:98:20:4E:07", vendor: "Apple", host: "macbook-pro", os: "Apple macOS 14" },
  { ip: "192.168.1.11", mac: "7A:12:55:E0:91:3C", host: "iphone", ports: [] },
  { ip: "192.168.1.12", mac: "9E:44:0B:6D:A2:15", host: "ipad", ports: [] },
  { ip: "192.168.1.13", mac: "98:FA:9B:4C:10:E3", vendor: "Lenovo", host: "linux-workstation", os: "Linux 6.8" },
  { ip: "192.168.20.20", mac: "F0:B3:EC:09:5D:72", vendor: "Apple", host: "apple-tv", zone: "iot", ports: [[7000, "airplay"]] },
  { ip: "192.168.20.21", mac: "00:04:3C:5D:19:A0", vendor: "Sonos", host: "sonos-living-room", zone: "iot", ports: [[1400, "http", "Sonos UPnP", "1.0"]] },
  { ip: "192.168.20.22", mac: "EC:71:DB:6A:30:4F", vendor: "Reolink", host: "garden-cam", zone: "iot", hints: ["webcam"], ports: [[443, "https"]] },
  { ip: "192.168.20.23", mac: "18:60:24:77:0B:5E", vendor: "Hewlett Packard", host: "hp-envy", zone: "iot", hints: ["printer"], ports: [[443, "https"], [631, "ipp"]] },
  { ip: "192.168.30.30", mac: "6E:8D:F1:03:C7:29", host: "guest-phone", zone: "guest" },
];

const scan = (hosts: H[], at: string, network: string, internet: Internet): Scan => ({ at, source: "lamplight", network, gateway: "192.168.1.1", devices: hosts.map(build), internet });

export const SCENARIOS: Scenario[] = [
  {
    id: "flat",
    name: "Flat shared Wi-Fi",
    blurb: "A flat where the camera, printer, TV and laptops all share one network.",
    lesson: "Every device can reach every other, so one weak camera puts the laptops and the storage within reach.",
    scan: scan([...FLAT, FLAT_NEW], "2026-12-12T20:00:00Z", "192.168.1.0/24", NET({ mappings: [DOOR] })),
    before: scan(FLAT.map(FLAT_BEFORE_PRINTER), "2026-12-05T20:00:00Z", "192.168.1.0/24", NET()),
  },
  {
    id: "dev",
    name: "Developer workstation on shared Wi-Fi",
    blurb: "Two coding machines on a home or PG network with dev tools left open.",
    lesson: "Docker, Redis, Ollama and Jupyter were started for local work but listen on every address, so anyone on the Wi-Fi can use them.",
    scan: scan(DEV, "2026-12-12T20:00:00Z", "192.168.1.0/24", NET({ wifi: { ssid: "Simulated PG", security: "WPA2-Personal" } })),
  },
  {
    id: "segmented",
    name: "Segmented and hardened",
    blurb: "A router with a main network, a gadget network and a guest network, and nothing left open.",
    lesson: "Gadgets can't start a connection to your computers, guests can't see anything, and there is nothing to fix.",
    scan: scan(SEG, "2026-12-12T20:00:00Z", "192.168.0.0/16", NET({ wifi: { ssid: "Simulated", security: "WPA3-Personal" } })),
  },
];
