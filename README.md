# Lamplight

Scans your network and shows every device on a map of trust: your own devices, smart gadgets, and anything you don't recognise yet. Tap a device to see what it could reach if it were taken over, then fix it with steps for your router. The scanner is one file with no dependencies and serves the app from 127.0.0.1, so scan data stays on your computer.

Live: https://home-network-guardian.vercel.app (three simulated networks)

## What it does

- Puts the router in the middle and every device on a ring: yours, gadgets and shared devices, or to identify
- Shows what a taken-over device could reach, assumed from the usual router rules, and a what-if for moving gadgets to their own network
- Flags open cameras, Telnet, old file sharing, UPnP doors to the internet, and dev tools left open on a laptop: Docker, Redis, Ollama, Jupyter, SSH
- Treats a private Wi-Fi address as normal, not as an intruder
- Gives router steps for Airtel Xstream, JioFiber, TP-Link, ASUS, Netgear and UniFi (menu names change between firmware versions), and firewall commands for Windows, ufw, nftables and macOS pf
- Confirms the worst problems with read-only checks. Version-based CVE matches are marked possible
- Compares two scans to show who joined and what was fixed
- Reads the scanner's file, `nmap -oX` XML, `arp -a` and router lease lists. Files that define XML entities or are huge are refused
- Nothing to install: paste what `arp -a` (or `ip neigh`) prints, or your router's lease list, and the map fills in
- Router walkthrough: pick your router (Airtel Xstream, JioFiber, TP-Link, ASUS, Netgear, UniFi or other) and tick through every job; each tick takes a problem off the open list
- Exports a checklist and a spreadsheet that can hide hardware addresses and device names
- Keys: J and K move between devices, X ticks off the top problem, R shows or hides what it could reach, ? lists them
- `/rigor` shows what was measured, with the limits

## Run

```
npm install
npm run dev
npm test
npm run rigor
```

To scan your own network:

```
node scanner/lamplight.cjs scan
```

The scanner only scans private IPv4 networks no larger than a /22. It refuses public addresses.

Needs Node 22.13 or newer.

MIT.
