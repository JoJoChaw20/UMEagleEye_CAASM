# Ubuntu server (umeagleeye): what to mark on the Alerts page

Generated 21 Dec 2026 from the 238 open package alerts after the 14:56 SBOM scan. Each block is one bulk action: tick the alerts, press the button, paste the reason.

## 1. Fix (do not mark: upgrade, then re-scan) (3 alerts)

**Fix available: upgrade to 9.7-3ubuntu2.1**

coreutils

**Fix available: upgrade to 2.33.0**

py:requests

**Fix available: upgrade to 2.8.0**

py:urllib3

## 2. Leave open (4 alerts)

**The matched CVE has no score or description yet. Re-check later.**

openssh-client, openssh-server, openssh-sftp-server

**The running kernel. Most CVEs need local code or hardware this VM lacks, but a kernel cannot be cleared wholesale. Keep one alert open; nothing is fixable yet.**

linux-modules-7.0.0-48-generic

## 3. Mark false positive (44 alerts)

**Matched through the Samba source package; the vulnerable code is in smbd and the AD DC modules, not this library.**

python3-samba, libldb2, libtevent0t64, libtdb1, python3-tdb, tdb-tools, libtalloc2, python3-talloc, python3-ldb

**Userland kernel tools matched through the linux source package; the kernel CVEs are in the kernel, not these binaries.**

bpftool, linux-perf, linux-tools-common, linux-tools-7.0.0-48, linux-tools-7.0.0-48-generic

**RPM tooling on an Ubuntu host; nothing builds or installs RPMs.**

librpmio10, rpm-common, librpm10, librpm-sequoia-1

**Matched through the avahi source package; the CVEs are in the daemon, not these client libraries.**

libavahi-common3, libavahi-core7, libavahi-client3, libavahi-common-data

**Leftover local scanner from the removed OpenSCAP integration; only runs when invoked.**

openscap-scanner, openscap-common, libopenscap33

**BusyBox is used only inside the initramfs at boot; its tftpd, ftpd and httpd never run.**

busybox-static, busybox-initramfs

**The vendored urllib3 inside pip only runs when pip downloads from an index; not a service path.**

python3-pip, python3-pip-whl

**Telnet client only; the CVEs are in the inetutils ftp client and talkd, which are not installed or running.**

inetutils-telnet, telnet

**No iSCSI session on a VMware virtual disk; iscsiuio is not running.**

libopeniscsiusr, open-iscsi

**VMware VM: CPU microcode is applied by the hypervisor, not the guest.**

amd64-microcode, intel-microcode

**No RPC service (rpcbind, NFS) is listening.**

libtirpc-common, libtirpc3t64

**DHCP is handled by systemd-networkd; dhcpcd is not running.**

dhcpcd-base

**No remote log reception is listening (no 514/6514); the CVEs need a crafted network log message.**

rsyslog

**VMware VM: none of the WiFi or GPU hardware this firmware targets is present.**

linux-firmware

**No cupsd is listening (631).**

libcups2t64

**Needs an iOS device plugged into this server VM.**

libimobiledevice-1.0-6

**No Twisted server (IRC, telnet, IMAP, XMPP) is running; it is a dependency of system tools.**

python3-twisted

**dnsmasq is not running; port 53 belongs to systemd-resolved.**

dnsmasq-base

## 4. Accept risk (187 alerts)

**Local-only flaw; no untrusted local users on this server and nothing listening feeds it attacker input. No Ubuntu fix yet.**

libmount1, binutils-x86-64-linux-gnu, libfdisk1, open-vm-tools, libdevmapper-event1.02.1, passwd, patch, xfsprogs, libc-bin, python3-apport, python3-problem-report, libc-dev-bin, libc-gconv-modules-extra, libc6-dev, locales, libblockdev-nvme3, libmm-glib0, libblockdev3, libpackagekit-glib2-18, libuuid1, udev, screen, systemd-cryptsetup, appstream, libappstream5, kpartx, libmpathcmd0, gnupg-l10n, gpg-wks-client, binutils, binutils-common, libbinutils, libctf-nobfd0, libctf0, libgprofng0, libc6, apport, libacl1, libblockdev-crypto3, libblockdev-fs3, libblockdev-loop3, libblockdev-mdraid3, libblockdev-utils3, eject, libblkid1, liblastlog2-2, libsmartcols1, login, mount, util-linux, uuid-runtime, libpam-systemd, libsystemd-shared, libsystemd0, libudev1, systemd, systemd-resolved, systemd-sysv, libefiboot1t64, modemmanager, libefivar1t64, libclang-cpp21, libclang1-21, libllvm21, libmpathpersist0, libmultipath0, multipath-tools, apport-core-dump-handler, dmeventd, dmsetup, libdevmapper1.02.1, liblvm2cmd2.03, lvm2, gpgconf, gpgv, dash, kbd, secureboot-db, libnss-systemd, gir1.2-packagekitglib-1.0, libblockdev-smart3, libblockdev-part3, libblockdev-swap3, fdisk, util-linux-extra, dirmngr, gnupg, gpgsm, gnupg-utils, gpg, login.defs, gpg-agent, libpolkit-agent-1-0, libpolkit-gobject-1-0, polkitd, libsframe3, bsdextrautils, bsdutils, mtr-tiny, packagekit, cpio

**Parser-library flaw; reachable only through a process that feeds it attacker input, and no listening service here does. No Ubuntu fix yet.**

python3-setuptools-whl, python3-pkg-resources, libgnutls30t64, python3-pygments, liblmdb0, librtmp1, libxml2-16, python3-setuptools, gir1.2-glib-2.0, libyaml-0-2, libinih1, libfyaml0, libglib2.0-0t64, libglib2.0-bin, libglib2.0-data, libduktape207, libp11-kit0, libgirepository-2.0-0, python3-configobj, gir1.2-girepository-3.0, libxslt1.1, libicu78, libsqlite3-0, libmspack0t64, libslang2, libexpat1

**Distribution-managed Python module (the Ubuntu python3-* package, same files reported twice). The upstream fix version cannot be applied by pip here; take it from apt when Ubuntu ships it.**

py:idna, py:oauthlib, py:pip, py:jaraco-context, py:pygments, py:pyjwt, py:pyopenssl, py:certifi, py:wheel, py:setuptools, py:cryptography, py:httplib2, py:twisted, py:pyasn1

**Interpreter CVEs reachable only when a program feeds them untrusted input; no Python service is listening.**

libpython3.14, libpython3.14-stdlib, python3.14-gdbm, python3.14-minimal, python3.14-venv, libpython3.14-minimal, python3.14

**Kerberos client libraries; no KDC or kadmin service is running here, so the server-side CVEs are not reachable. No Ubuntu fix yet.**

libk5crypto3, libgssapi-krb5-2, libkrb5-3, libkrb5support0, krb5-locales

**Lab SMB service (needed for discovery tests). Bound to the lab interface, hosts allow 192.168.36.0/24, ufw-restricted. No Ubuntu fix yet; review when one ships.**

samba, samba-common-bin, samba-libs, libwbclient0, samba-common

**Lab SNMP service (needed for discovery tests). Read-only community limited to lab subnets, ufw-restricted. No Ubuntu fix yet.**

snmp, libsnmp40t64, libsnmp-base, snmpd

**Local tool or library; reachable only through a user or script running it on attacker-supplied input. No Ubuntu fix yet.**

liberror-perl, python3-yaml, python3-certifi, less

**C++ runtime library CVEs; reachable only through a process that feeds attacker input to the affected code, and no listening service does. No Ubuntu fix yet.**

gcc-16-base, libatomic1, libgcc-s1, libstdc++6

**The top CVEs are in the QUIC stack; nginx here serves HTTP/1.1 and HTTP/2 only. No Ubuntu fix yet.**

openssl, openssl-provider-legacy, libssl3t64

**Disk-encryption tooling run only by root locally; not reachable from the network. No Ubuntu fix yet.**

cryptsetup, cryptsetup-bin, libcryptsetup12

**The CVE needs ssl_early_data on, which is off by default. Confirm the config; no Ubuntu fix yet.**

nginx-common, nginx

**Local scanning tool; exploitation needs scanning a host that sends crafted replies.**

nmap, nmap-common

**containerd API is a local socket; the HTTP/2 and punycode CVEs are in vendored Go libraries on paths no remote peer reaches. No Ubuntu fix yet.**

runc, containerd

**Client use only; needs a clone or patch from a malicious repository.**

git-man, git

**Docker runs the lab databases on the lab LAN on purpose (discovery test targets). API is a local socket, ports reachable only from the lab network. No Ubuntu fix yet.**

docker.io

**The CVEs are in Go crypto/ssh paths snapd does not use as a server. No Ubuntu fix yet.**

snapd

**Lab mDNS service (needed for discovery tests). Limited to lab interfaces and subnets by avahi and ufw. No Ubuntu fix yet.**

avahi-daemon
