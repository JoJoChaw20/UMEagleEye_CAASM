# EagleEye local tool

A small Node program (Node 22+) that runs **signed catalog fix steps** on your own machine. The EagleEye dashboard, open in your browser, calls it on `127.0.0.1`. It never accepts a raw command: only a grant signed by the EagleEye server, for this machine, for one catalog action.

## Build and start

```
cd tools/local-mcp
npm install
node build.mjs
node dist/eagleeye-local-mcp.mjs --public-key grant-public.pem
```

It prints the address and a one-time **token**. Paste the token into the dashboard's Solve panel. The token expires after 30 idle minutes; restart the tool for a new one.

## Flags

- `--public-key <file>` (required): PEM public key that verifies grants.
- `--origin <url>` (repeatable): extra dashboard origin to allow. Defaults: `https://umeagleeye.csnet.my`, `https://umeagleeye.pages.dev`, `https://staging.umeagleeye.pages.dev`.
- `--port <n>` (default `47831`).

## Security

- Binds `127.0.0.1` only. Refuses any `Host` other than `127.0.0.1:<port>` / `localhost:<port>`, and any `Origin` not in the list.
- Every request except the CORS preflight needs the token (`x-eagleeye-token`).
- A grant runs once (replays are refused) and only on the machine it names.

## Elevation

The tool never raises its own rights. Steps such as blocking a port or stopping a service need Administrator (Windows: start the terminal "as Administrator") or root (Linux: `sudo`). Without them those steps are refused with a clear message. The tool prints at start whether it is elevated.

Windows and Linux only.
