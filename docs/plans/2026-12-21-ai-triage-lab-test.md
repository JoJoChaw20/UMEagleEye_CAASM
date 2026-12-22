# Offline AI triage test: staging "lab network" tenant (21 Dec 2026)

A dry run of the offline design in `2026-12-21-ai-alert-triage.md`, done by hand in a Claude Code session
(Claude Mythos 5.1, medium effort) on the current staging data. Nothing was written to the database. The
per-alert verdicts are in `2026-12-21-ai-triage-lab-verdicts.json` (295 alerts, every one judged).

## What was exported (read-only, `wrangler d1 execute --remote`)

| Device | Role | Open package alerts | Findings | KEV | No fix |
|---|---|---|---|---|---|
| umeagleeye (Ubuntu 26.04 server, crit 10) | sshd, nginx 80/443/8443, smbd 139/445, snmpd 161, avahi 5353, docker-proxy 3306/5432/6379/8080/27017 on the LAN address, firewall off, running kernel 7.0.0-44 | 278 | 7,616 | 1 | 244 |
| LAB-WIN11 (Windows 11 VM, crit 4) | RDP, SMB, WSD; Defender + firewall on; 10 software items, Python 3.13, no Java/Node/.NET | 17 | 85 | 1 | 0 |

Inputs the judgement used: listening ports with the process behind each (endpoint inventory), installed software,
the SBOM component list from R2 (no file paths: Syft locations are stripped before upload), the top CVEs with
EPSS/KEV/fix and descriptions, running vs installed kernel, VM hardware.

## Result

| | LAB-WIN11 | umeagleeye |
|---|---|---|
| Alerts | 17 | 278 |
| Likely exploitable here | 0 | 10 |
| Needs review | 1 (log4j, KEV) | 6 |
| Unlikely, **high** confidence | 16 | 76 |
| Unlikely, medium confidence | 0 | 186 |
| Duplicates of another alert | 0 | 13 |
| P3 before → after, with the plan's rule (only high-confidence verdicts move P3 → P4) | 16 → 0 | 277 → 201 |
| P3 after, if medium-confidence verdicts may move too | 0 | 277 → 15 |

**Fix first** on umeagleeye: Samba (smbd on 139/445, firewall off), snmpd (161 on every interface), avahi-daemon
(5353), then the Docker exposure (five container ports bound to the LAN address). On LAB-WIN11 nothing: all 17
alerts are the test corpus below.

## What the model found that the rules cannot see

1. **A planted test corpus.** Both machines carry the identical old set (log4j-core 2.14.1, commons-text 1.9,
   snakeyaml 1.30, jackson-databind 2.9.10, Django 3.2, Werkzeug 2.0.0, urllib3 1.26.4, axios 0.21.0, lodash
   4.17.15, Newtonsoft.Json 12.0.1 ...) next to a component named `SbomTestApp 1.0.0`. Neither machine has a
   Java, Node or .NET runtime in its inventory, and no listening process could load them. 17 of LAB-WIN11's
   17 alerts and 17 of umeagleeye's are this corpus, including the only KEV alert on each machine. The KEV one
   stays P2 by rule; the right action is delete the folder or close as accepted risk with that reason.
2. **Source-package fan-out.** The 278 Ubuntu alerts are 124 source packages: util-linux ×15, samba ×14,
   libblockdev ×10, systemd ×10, gnupg2 ×10, linux ×9, binutils ×8, python3.14 ×7, dbus ×7 ... One `apt upgrade`
   fixes a whole group; one alert per source package would cut 278 to 124 with no AI at all.
3. **Matched through the source, vulnerable code elsewhere.** bpftool, linux-perf and linux-tools carry the
   kernel's 615 CVEs because Grype matches the `linux` source package; libtalloc2, libtevent, libtdb, libldb
   and the python3-samba bindings carry smbd's CVEs the same way. 16 alerts, high confidence, not applicable.
4. **Not running on this host.** rsyslog (no remote reception), rsync (no daemon), dnsmasq (resolved owns :53),
   libtirpc (no rpcbind), CUPS (no cupsd), telnet (client only; CVEs in ftp/talkd), open-iscsi, busybox
   (initramfs only), dhcpcd (networkd runs DHCP), SASL server mechanisms, RPM tooling on Ubuntu, OpenSCAP leftovers,
   libimobiledevice on a server VM: 26 alerts, high confidence.
5. **Hardware the VM does not have.** linux-firmware (WiFi/GPU blobs), amd64/intel microcode (applied by the
   hypervisor), the installed-but-not-running 7.0.0-43 kernel and its tools: 7 alerts, high confidence.
6. **Deb/pypi double counting.** Thirteen Ubuntu-packaged Python modules are reported twice: once as the deb
   (no Ubuntu fix) and once as a pypi package with an upstream fix version that cannot be applied to a
   deb-managed module (python3-jwt / pyjwt, python3-cryptography / cryptography, python3-twisted / twisted ...).
7. **The medium bucket.** 186 alerts are local-only or parser-library flaws (util-linux, systemd, dbus, glibc
   iconv, sqlite, expat, gnupg, binutils, vim ...) on a server with no untrusted local users and no listening
   service that feeds those parsers attacker input. The model is right that they are not urgent, but it cannot
   prove a negative for a library, so they stay medium. Whether medium may move an alert one tier is decision D1.

## What this says about the plan

- The high-confidence verdicts alone remove a quarter of the Ubuntu P3 alerts and all of the Windows ones, and
  they come with a reason a person can check in a minute. Allowing medium-confidence verdicts to move one tier
  would leave 15 P3 alerts on the server, which is the list an admin would actually work.
- Findings 2, 3 and 6 are deterministic and belong in the product before any AI: one alert per source package
  (purl `upstream=`), a "matched through source package" flag for tools/libraries without the vulnerable binary,
  and suppression of the pypi twin of a deb-managed module. Together they cut 278 to about 110 with no model.
- The knowledge file (output B of the plan) falls out of this run directly: every rule in the verdict script is
  keyed by package name with a reachability condition (listening port, running process, VM hardware, local-only).
- The agent should ship file paths for non-deb components (Syft has them; they are stripped today). With a path
  the fixture would have been settled by the path alone, and a jar under a web app's `lib/` would be "likely".
- Nothing here needed Mythos specifically: the judgement is package knowledge plus the host's listening table.
  Opus or Sonnet in the same session would reach the same verdicts; the evaluation should confirm that.

## Not done

- No hand-labelled ground truth yet: the precision/recall numbers in the plan's step 6 are still to be measured.
- The verdicts were not imported; the import path, chips and ranking hook do not exist yet.
- The Windows VM's inventory has no listening-process detail beyond port and process name, which is enough here
  but would not be for a Windows server running Java services.
