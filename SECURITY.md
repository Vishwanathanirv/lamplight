# Security

## Report a vulnerability

Use **Report a vulnerability** on the repository's Security tab (GitHub private reporting). Please do not open a public issue for a security problem.

## Scope

The scanner in `packages/scanner/` (the one file `scanner/lamplight.cjs` is built from), the checks and parsers in `packages/core/`, and the site in `apps/web/`. Only the latest commit on `main` is supported.

## Threat model

Lamplight is a program you run on your own computer that scans your own network. The risks are a malicious download, a website trying to use the scanner's local server, a device on the network sending hostile replies, and the tool being pointed somewhere it should not go.

| Asset | Who might attack it | How | Defence |
| --- | --- | --- | --- |
| The computer running the scanner | Someone who swaps the download | A tampered `lamplight.cjs` | The build is one dependency-free file, written with a `.sha256` next to it; the site shows the fingerprint and a one-line check for Windows, macOS and Linux, and links to the source |
| The scanner's local server | A website open in the same browser | Reading scan data or fetching device pages through `127.0.0.1` | The server listens on `127.0.0.1` only; every data request needs the key printed at start-up (compared in constant time); cross-origin access is granted only to the hosted site and local addresses, and only for the data endpoints |
| The same server | A site using DNS rebinding | Pointing its own name at `127.0.0.1` to read local pages | The `Host` header must be `127.0.0.1`, `localhost` or `[::1]` with the right port, or the request gets a 421 |
| Networks that are not yours | A user, or a script that calls the scanner | Scanning public addresses or very large ranges | Public addresses are refused, and so are ranges larger than /22 or smaller than /30; the page-fetch endpoint accepts only private addresses inside the range being watched, GET only, with a size cap and timeout |
| Passwords on devices | A tool that tries logins | Guessing or using credentials | Nothing in Lamplight uses or guesses a password; the safe checks (open camera stream, anonymous FTP, SMB1) only read what a device offers to anyone |
| The scanner's host | A device that answers with hostile data | Oversized or malformed banners, pages, certificates and name replies | Reads are length-limited with timeouts; the page fetch is capped at 3 MB; parsers return nothing on bad input rather than throwing |
| The hosted site | Injected script | XSS | A Content Security Policy allows only the app's own code; the same policy is sent by the local server |

## What this does not protect against

- A person who can already run programs on your computer, or who can read the key from your terminal.
- Someone on your network who is quiet. A device that ignores every connection shows up with nothing open.
- A router that lies. UPnP and DNS answers come from the router and are taken as given.
- Running it on a network you do not own or have permission to test.

## Known limits

- The page-fetch endpoint connects to devices with certificate checks off, because home devices almost always use self-signed certificates. It only reads what the device sends.
- The live key can also travel in a link's query string, so it can end up in the browser history of that computer. It lasts only for that run of live mode.
- Device type is a weighted guess from public clues. Treat it as a hint.
- The vendor table comes from the IEEE registry and may be out of date for new devices.

## Dependencies

The built scanner has no runtime dependencies: the shared core is bundled into the one file. Build and test tools only. GitHub Dependabot alerts are on and none are open.
