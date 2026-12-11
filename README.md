# Lamplight

Scans your home network, puts every device on a floor plan of your house, and lists what to fix tonight in plain words. The scanner is one file with no dependencies and serves the app from 127.0.0.1, so scan data stays on your computer.

Live: https://home-network-guardian.vercel.app (a made-up home)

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

## Limits

- A website can't see your home network, so the scan has to run on a computer in the house.
- It doesn't test passwords. It tells you where a default one is likely to matter.
- Device type is a weighted guess from public clues. You can correct it.
- It looks from the inside. What your router exposes to the internet needs a check from outside.
- Page fetches from devices skip certificate checks, because home devices use self-signed ones.

MIT.
