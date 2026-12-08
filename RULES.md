# Lamplight

Home-network scanner and viewer. Vite + React + TypeScript + Tailwind web app (static, no backend) and a dependency-free Node scanner (`scanner/lamplight.cjs`, built from `packages/scanner`). Shared logic in `packages/core`.

## Commands
- `npm run dev` (site on :5173) · `npm run build`
- `npm run lint && npm run typecheck && npm test` before every commit
- `npm run test:e2e` (Playwright, production CSP)
- `npm run scan` runs the scanner from source · `npm run oui` rebuilds the IEEE vendor table

## Layout
- `packages/core` parsers (Lamplight JSON, nmap XML, `arp -a`), vendor lookup, classification, checks
- `packages/scanner` the scanner CLI and its local server (`live` mode)
- `apps/web/src` the app: `main.tsx` shell, `MapView`/floor plan, `sheets.tsx`, `device.tsx`, `network.tsx`, `run.tsx` (scan your home), `report.tsx`

## Rules
- One dark theme (the printed report is paper). No italics. No intro modal, "How it works" or "Try it". The example home is labelled made-up wherever it shows.
- Scans never leave the user's computer. The scanner refuses public addresses and ranges over /22 and never uses a password.
- Checks that prove a problem are read-only and marked Checked; version matches are marked Possible.
- No personal details or repo links in code, UI or metadata.
