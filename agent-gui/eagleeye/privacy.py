"""The data-collection notice shown before the agent first runs (PDPA 2010: notice).
Bump CONSENT_VERSION whenever what is collected changes, so the notice is shown again.
Since 2.4.0 what is collected is the organisation's decision (agent settings set on the
dashboard), as with any company device-management tool; the notice says what it is.

PDPA s.7(3) asks for the notice in the national language and in English, so it is shown in both:
Bahasa Melayu first, then English, with the usual clause that the English version prevails where
they differ. The Malay follows the official terms of the Act and the Commissioner's texts
(docs/i18n/glossary-ms.md)."""

from __future__ import annotations

                        # 2: software packages (SBOM) added; 3: SSDP/UPnP device announcements (passive);
                        # 4: automatic scan of newly heard devices (tenant setting), dashboard inventory requests;
                        # 5: the administrator sets what is collected from the dashboard (agent settings);
                        # 6: the inventory always includes software users installed for themselves, and
                        #    administrator account names are never sent;
                        # 7: threat sightings (DNS answers and connections checked on the computer)
                        # 8: in Bahasa Melayu and English (PDPA s.7(3)); USB storage settings in the inventory;
                        #    threat sightings also check the fingerprints of running programs
                        # 9: the computer may be chosen as its network's discovery sensor (listens, runs the
                        #    network scans, a weekly one); devices asked to describe themselves (UPnP,
                        #    WS-Discovery, SNMP with the organisation's community); IPv6 addresses; LLDP/CDP
CONSENT_VERSION = 9

NOTICE_TITLE = "Apa yang dikumpulkan oleh ejen ini / What this agent collects"

NOTICE_HTML_MS = """
<p>Ejen EagleEye membantu organisasi anda menyimpan inventori perantinya dan mengesan kelemahan
keselamatan. Ejen ini menghantar apa yang ditemuinya melalui HTTPS hanya ke pelayan EagleEye
milik organisasi anda sendiri, dan hanya pentadbir organisasi anda boleh melihatnya. Tiada apa-apa
dihantar kepada pihak lain.</p>

<h3>Penemuan rangkaian</h3>
<p>EagleEye organisasi anda mungkin memilih komputer ini sebagai <b>penderia penemuan</b> bagi
rangkaiannya: satu ejen di rangkaian itu yang mencari peranti yang tiada ejen (pelayan atau komputer
meja diutamakan berbanding komputer riba). Pentadbir boleh melihat dan menukar pilihan itu di papan
pemuka. Komputer ini kemudiannya mendengar rangkaian (lihat Pendengaran pasif) dan menjalankan imbasan
rangkaian: apabila pentadbir memulakannya dari papan pemuka, dan imbasan penuh seminggu sekali jika
organisasi anda menghidupkannya. Komputer lain dalam rangkaian itu hanya melaporkan inventori mereka
sendiri.</p>
<p>Imbasan merekodkan peranti yang ditemui: alamat IP dan MAC (serta alamat IPv6), nama peranti, port
terbuka, perkhidmatan di sebalik port itu, dan anggaran sistem pengendalian. Untuk mengetahui jenis
sesuatu peranti, ejen juga meminta peranti dalam rangkaian menerangkan diri mereka (UPnP, WS-Discovery
dan, jika organisasi anda menetapkan nama komuniti, SNMP) dan hanya membaca pengeluar, model dan nama
yang diberikan. Ejen tidak sekali-kali log masuk ke mana-mana peranti.</p>
<p>Jika organisasi anda menghidupkannya, peranti yang kali pertama didengar melalui pendengaran
pasif akan diimbas dengan cara yang sama beberapa minit kemudian, pada alamat peranti itu sahaja,
supaya pentadbir dapat mengetahui jenis peranti tersebut.</p>

<h3>Pendengaran pasif (pilihan; dihidupkan bagi penderia penemuan)</h3>
<p>Hanya membaca mesej penemuan yang disiarkan (ARP, mDNS, NetBIOS, DHCP, SSDP/UPnP) dan apa yang
diumumkan oleh suis rangkaian, titik akses atau telefon IP pada kabel tentang dirinya (LLDP/CDP), untuk
mengetahui nama dan alamat peranti, serta jenis peranti yang dinyatakan oleh setiap peranti. Ejen tidak
sekali-kali membaca kandungan trafik sesiapa.</p>

<h3>Pengesanan ancaman (pilihan, dimatikan secara lalai)</h3>
<p>Organisasi anda menyimpan senarai domain, alamat Internet dan cap jari fail (hash) yang diketahui
digunakan oleh penyerang. Apabila pengesanan ancaman dihidupkan, ejen menyimpan salinan senarai itu
dalam komputer ini dan menyemak tiga perkara terhadapnya, <b>dalam komputer ini</b>: jawapan kepada
carian nama domain (DNS) yang dibuat oleh komputer ini, alamat Internet yang disambungkannya, dan cap
jari program yang sedang berjalan. Hanya padanan yang dihantar: domain, alamat atau cap jari yang
tersenarai, sama ada ia carian, sambungan atau program, berapa kali dan bila, serta nama program dan
port bagi sambungan. Carian, sambungan dan program yang tiada padanan tidak sekali-kali disimpan atau
dihantar, jadi ejen tidak menyimpan rekod laman web yang anda lawati.</p>

<h3>Inventori komputer ini (dihidupkan secara lalai)</h3>
<p>Model perkakasan dan nombor siri, sistem pengendalian dan tampalan, tetapan keselamatan (tembok api,
antivirus, penyulitan cakera, Secure Boot, TPM, UAC, desktop jauh, SMBv1, dan tetapan storan USB: sama
ada pemacu USB disekat atau mesti disulitkan, tanpa membaca fail di dalamnya), <b>bilangan</b> akaun
pentadbir tempatan (tidak sekali-kali namanya), antara muka rangkaian, port yang boleh dicapai melalui
rangkaian bersama program di sebaliknya, dan perisian yang dipasang: program yang dipasang untuk semua
pengguna dan program yang dipasang oleh setiap pengguna yang log masuk untuk diri mereka sendiri (nama,
versi dan penerbit), kerana program yang lapuk ialah laluan biasa bagi penyerang.</p>

<h3>Pakej perisian (SBOM, dihidupkan secara lalai)</h3>
<p>Setiap hari (hanya folder yang berubah), seminggu sekali secara penuh, dan apabila anda atau
pentadbir memintanya, ejen menyenaraikan pakej perisian yang dipasang dalam folder tempat program
dipasang (pada Windows: Program Files dan ProgramData; pada Linux: sistem, bukan folder rumah pengguna),
serta mana-mana folder yang anda tambah, dan menyemaknya untuk kerentanan yang diketahui dalam komputer
ini. Ejen menghantar nama, versi, lesen dan pengecam setiap pakej, serta kerentanan yang ditemui. Ejen
membaca rekod pakej, bukan dokumen anda, dan tidak menghantar kandungan fail atau laluan fail.</p>

<h3>Tidak sekali-kali dikumpulkan</h3>
<p>Fail atau dokumen, sejarah pelayaran (pengesanan ancaman hanya menghantar padanan dengan senarai
ancaman, lihat di atas), kata laluan atau bukti kelayakan lain, ketukan kekunci, tangkapan skrin, e-mel
atau mesej, lokasi, atau kandungan trafik rangkaian.</p>

<h3>Siapa yang menentukan</h3>
<p>Pentadbir organisasi anda menetapkan apa yang dikumpulkan oleh ejen ini melalui papan pemuka
EagleEye; halaman Privacy (Privasi) menunjukkannya. Tetapan itu tidak diubah dalam komputer ini. Anda
boleh melihat pratonton apa yang akan dihantar pada bila-bila masa. Pentadbir boleh meminta inventori
baharu dari papan pemuka, dan boleh memadam inventori komputer ini daripada pelayan dengan
<i>Clear inventory</i> di halaman asetnya. Hanya inventori terkini yang disimpan; setiap pengumpulan
menggantikan inventori sebelumnya.</p>
"""

NOTICE_HTML_EN = """
<p>The EagleEye agent helps your organisation keep an inventory of its devices and find
security weaknesses. It sends what it finds over HTTPS to your organisation's own
EagleEye server only, where your organisation's administrators can see it. Nothing is
sent to anyone else.</p>

<h3>Network discovery</h3>
<p>Your organisation's EagleEye may choose this computer as its network's <b>discovery sensor</b>:
the one agent there that finds the devices which have no agent (a server or desktop is preferred to
a laptop). An administrator can see and change the choice on the dashboard. This computer then
listens to the network (see Passive listening) and runs the network scans: when an administrator
starts one from the dashboard, and a full scan once a week if your organisation has turned it on.
The other computers on the network only report their own inventory.</p>
<p>A scan records the devices it finds: IP and MAC addresses (and IPv6 addresses), device names,
open ports, the services behind them, and an operating-system guess. To tell what a device is,
the agent also asks the devices on the network to describe themselves (UPnP, WS-Discovery and, if
your organisation set a community name, SNMP) and reads only the maker, model and name they give.
It never logs in to any device.</p>
<p>If your organisation has turned it on, a device that passive listening hears for the
first time is scanned the same way a few minutes later, on that device's own address only,
so administrators can see what it is.</p>

<h3>Passive listening (optional; on for the discovery sensor)</h3>
<p>Reads only broadcast discovery messages (ARP, mDNS, NetBIOS, DHCP, SSDP/UPnP) and what the
network switch, access point or IP phone on the cable announces about itself (LLDP/CDP), to learn
device names, addresses and what kind of device each one says it is. It never reads the contents of
anyone's traffic.</p>

<h3>Threat sightings (optional, off by default)</h3>
<p>Your organisation keeps a list of domains, internet addresses and file fingerprints (hashes)
known to be used by attackers. With threat sightings on, the agent keeps a copy of that list on
this computer and checks three things against it, <b>on this computer</b>: the answers to the
domain-name (DNS) lookups this computer makes, the internet addresses it connects to, and the
fingerprints of the programs running on it. Only a match is sent: the listed domain, address or
fingerprint, whether it was a lookup, a connection or a program, how many times and when, and for
a connection the program's name and port. Lookups, connections and programs that match nothing are
never stored or sent, so the agent keeps no record of the websites you visit.</p>

<h3>This computer's inventory (on by default)</h3>
<p>Hardware model and serial number, operating system and patches, security settings
(firewall, antivirus, disk encryption, Secure Boot, TPM, UAC, remote desktop, SMBv1, and USB
storage settings: whether USB drives are blocked or must be encrypted, never the files on them), the
<b>number</b> of local administrator accounts (never their names), network interfaces,
network-reachable listening ports with the program behind them, and the installed software:
the programs installed for everyone and those each signed-in user installed for themselves
(name, version and publisher), because out-of-date programs are a common way in for attackers.</p>

<h3>Software packages (SBOM, on by default)</h3>
<p>Every day (only the folders that changed), once a week in full, and when you or an
administrator ask, the agent lists the software packages
installed in the folders programs install to (on Windows: Program Files and ProgramData;
on Linux: the system, not the home folders), plus any folder you add, and checks them
for known vulnerabilities on this computer. It sends each package's name, version,
licence and package identifier, and the vulnerabilities found. It reads package
records, not your documents, and sends no file contents or file paths.</p>

<h3>Never collected</h3>
<p>Files or documents, browsing history (threat sightings sends only matches with the
threat list, see above), passwords or other credentials, keystrokes, screenshots, email or
messages, location, or the contents of network traffic.</p>

<h3>Who decides</h3>
<p>Your organisation's administrator sets what this agent collects from the EagleEye
dashboard; the Privacy page shows them. They are not changed on this computer. You can preview exactly
what would be sent at any time. An administrator can ask for a fresh inventory from the
dashboard, and can delete this computer's inventory from the server with <i>Clear
inventory</i> on its asset page. Only the latest inventory is kept; each collection
replaces the previous one.</p>
"""

PREVAILS_HTML = """
<p><i>Notis ini disediakan dalam bahasa Melayu dan bahasa Inggeris. Jika terdapat percanggahan antara
kedua-dua versi, versi bahasa Inggeris hendaklah diguna pakai. / This notice is given in Bahasa Melayu
and English. Where the two versions differ, the English version prevails.</i></p>
"""

NOTICE_HTML = (PREVAILS_HTML + "<h2>Bahasa Melayu</h2>" + NOTICE_HTML_MS
               + "<hr><h2>English</h2>" + NOTICE_HTML_EN)
