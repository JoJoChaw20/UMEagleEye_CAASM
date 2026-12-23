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

The tool allows these dashboard addresses by default: `https://umeagleeye.csnet.my`, `https://umeagleeye.pages.dev` and `https://staging.umeagleeye.pages.dev`. If you open the dashboard from any other address, start the tool with `--origin` for it.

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

Each heading is the text the panel shows.

**Could not reach the local tool. Check that it is running and the address is right.**
The panel cannot reach the tool. Check that the tool is running and that the terminal shows its address. Check the port matches. If the address in the panel is not `127.0.0.1:47831`, change it.

**The local tool rejected the token. Copy the token it printed at start.**
The token is wrong or from an older start. Copy the token from the terminal where the tool is running and paste it again.

**The token expired. Restart the local tool and paste the new token.**
The token is good for 30 idle minutes. Restart the tool, copy the new token, paste it into the panel, then resume the run.

**The local tool does not allow this dashboard address. Start it with --origin for this site.**
You opened the dashboard from an address that is not in the tool's list (see the defaults above). Restart the tool with `--origin <the dashboard address>`.

**Refused: this is not your device, the grant is for another machine.**
The grant names a different hostname from this machine. Run the tool on the device the advisory is about. If the hostname changed, wait for the agent to report the new name, then start a new run.

**The browser blocks the page from calling 127.0.0.1**
Some browsers block a public web page from calling a local address. Look for a "local network access" prompt and allow it for the dashboard. Try Chrome or Edge. Check that no extension, VPN or proxy blocks `127.0.0.1`. If it is still blocked, tell your admin. A command-line way to run a grant is planned.

**A step is refused for rights**
Restart the tool as Administrator or root. See Elevation above.

**This step already has a grant. Report it as done, failed or skipped, or cancel the run.**
EagleEye signs one grant per step in a run, and it will not sign a second one. Report the step as done, failed or skipped, or cancel the run and start a new one.

**The local tool says "grant expired" or "already ran"**
"grant expired": the 5-minute grant ran out before the step ran. "already ran": the tool already ran this grant once and refuses a replay. In both cases the step has a grant on EagleEye's side, so you cannot get a new one for it. Check the device, report the step as done, failed or skipped, or cancel the run and start a new one.
