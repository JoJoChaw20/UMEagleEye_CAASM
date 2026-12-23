# Solve local tool

Written for: engineers who fix advisories on their own Windows or Linux machine from the EagleEye dashboard.

## What it is

A small Node program that runs on your machine. The dashboard, open in your browser, sends it a signed step. The tool runs that one catalog step and reports the exit status. It fixes only the machine it runs on.

## Before you start

- Node 22 or newer.
- Your company has Solve turned on (a tenant admin does this).
- You have the `advisory.update` permission.
- The machine is known to EagleEye: it has an agent and a hostname on its asset.

## Install and build

```
cd tools/local-mcp
npm install
node build.mjs
```

This writes `dist/eagleeye-local-mcp.mjs`.

## Get the public key

The tool needs EagleEye's public key to check grants.

1. Sign in to the dashboard.
2. Open `/api/v1/solve/public-key` on your EagleEye API (with your Bearer token, or copy the `public_key_pem` value from the response).
3. Save the PEM text, from `-----BEGIN PUBLIC KEY-----` to `-----END PUBLIC KEY-----`, in a file such as `grant-public.pem`.

The key is public. It can only check signatures.

## Start

```
node dist/eagleeye-local-mcp.mjs --public-key grant-public.pem
```

The tool prints its address (`http://127.0.0.1:47831` by default) and a one-time token. Paste the token into the Solve panel on the advisory page. The token expires after 30 idle minutes. Restart the tool for a new one.

Options:

- `--port <n>`: change the port.
- `--origin <url>`: allow another dashboard address. Repeat the flag for more than one.

## Elevation

The tool never raises its own rights. Some steps need more:

- Blocking a port and stopping a service need Administrator on Windows or root on Linux.
- Windows: open the terminal with "Run as administrator", then start the tool.
- Linux: start it with `sudo`.

At start the tool prints whether it runs as Administrator/root. Without those rights, steps that need them are refused with a clear message. Checks and some package upgrades may still work.

## What it refuses

- Any request without a valid grant. It never takes a raw command.
- A grant with a bad signature, an expired grant (5 minutes), or a grant it has already run.
- A grant for another hostname.
- Actions outside the catalog. Only `check.version`, `check.port`, `check.service`, `pkg.upgrade`, `firewall.block_port` and `service.stop_disable` run.
- Protected services and ports (SSH, firewall, EagleEye itself and similar).
- Any `Host` other than `127.0.0.1` or `localhost`, and any dashboard origin that is not in its list.

It listens on `127.0.0.1` only. Other machines cannot reach it.

## Troubleshooting

**"Not connected"**
The panel cannot reach the tool. Check that the tool is running and that the terminal shows its address. Check the port matches. Paste the token again. If the tool was restarted, the old token no longer works.

**"Token expired"**
The token is good for 30 idle minutes. Restart the tool, copy the new token, and paste it into the panel. Then resume the run.

**"This is not your device"**
The grant names a different hostname from this machine. Run the tool on the device the advisory is about. If the hostname changed, wait for the agent to report the new name, then start the run again.

**The browser blocks the page from calling 127.0.0.1**
Some browsers block a public web page from calling a local address. Look for a "local network access" prompt and allow it for the dashboard. Try Chrome or Edge. Check that no extension, VPN or proxy blocks `127.0.0.1`. Make sure you opened the dashboard from an address in the tool's origin list, or add it with `--origin`. If it is still blocked, tell your admin. A command-line way to run a grant is planned.

**A step is refused for rights**
Restart the tool as Administrator or root. See Elevation above.

**A grant is refused as already used or expired**
Start the step again from the panel. EagleEye signs a fresh grant. Each step gets one grant per run.
