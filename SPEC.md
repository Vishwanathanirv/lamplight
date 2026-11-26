# Lamplight · Spec

## Problem
Homes have dozens of connected devices; nobody can say which one is risky. Scanners answer in port numbers.

## Core (MVP)
Every device on a floor plan of your home, ranked by what to fix tonight, with the fix in plain steps.

## Flow
1. Open: the made-up example home, labelled, with "Scan yours"
2. Scan your home: run `lamplight.cjs scan` (or nmap, or `arp -a`), then drop or paste the file
3. Home sheet: devices count, how many need you tonight, what is new
4. Device: what it is and how sure, problems with steps, Done ticks, rename, move room, history
5. Network: router, Wi-Fi lock, UPnP forwards, speed, DNS
6. What changed: compare two scans
7. Live: `lamplight.cjs live` streams joins, leaves and lag
8. Report: printable security report

## Data (browser only, localStorage)
| Key | Holds |
| --- | --- |
| lamplight-scans-v* | parsed scan reports (devices, services, issues) |
| lamplight-places-v* | user-set name and room per device (by MAC) |
| lamplight-done-v* | issues ticked off |
| lamplight-view | house plan or table |

No server, no account, no upload.

## States
- Empty: no scan yet → example home, labelled, with "Scan yours".
- Errors: unreadable file → which format was expected; live scanner unreachable → status shows Connecting or Go live.

## Out of scope
Active exploitation, password guessing, scanning public ranges.
