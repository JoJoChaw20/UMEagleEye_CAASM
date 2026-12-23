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

`npm install` here is all the build needs: the shared catalog code under `../../workers/src` uses `zod`, which comes from this folder's own `node_modules` (the workers folder needs no install). `node build.mjs` fails if the bundle takes a package from anywhere else.

## What it runs

- Checks report done when they ran; what they saw goes in the detail ("Not listening (exit 1)"). Only a check that could not start or timed out fails.
- Package upgrades with `apt`, `dnf` or `apk`. `npm` and `pip` steps are refused ("Run this in the project folder by hand."): they act on a project folder the tool does not know.
- Time limits: 10 minutes for a package upgrade, 2 minutes for anything else. At the limit the whole process tree is killed (Linux: the step's process group; Windows: `taskkill /T`).
- Grants live 5 minutes and are checked against this machine's clock. Keep the clock synced: more than 5 minutes off makes every grant expire.

## Elevation

The tool never raises its own rights. Steps such as blocking a port or stopping a service need Administrator (Windows: start the terminal "as Administrator") or root (Linux: `sudo`). Without them those steps are refused with a clear message. The tool prints at start whether it is elevated.

Windows and Linux only.
