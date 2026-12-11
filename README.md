# Lamplight

Scans your home network, puts every device on a floor plan of your house, and lists what to fix tonight in plain words. The scanner is one file with no dependencies and serves the app from 127.0.0.1, so scan data stays on your computer.

Live: https://home-network-guardian.vercel.app (a made-up home)

## What it does

- Finds every device on your network and puts it in the room it lives in, on a floor plan
- Marks risky devices amber or red, and leaves unknown ones on the doorstep
- Lists what to fix in plain words, with "tonight" or "this week"
- Confirms the worst problems with read-only checks, like a camera stream with no password or anonymous FTP
- Marks version-based CVE matches as possible, not proven
- Shows what changed between two scans
- Also reads nmap output or `arp -a`

## Run

```
npm install
npm run dev
npm test
```

To scan your own network:

```
node scanner/lamplight.cjs scan
```

Needs Node 22.13 or newer.

MIT.
