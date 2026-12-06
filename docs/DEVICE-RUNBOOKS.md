# Device runbooks — the per-class map

TERA has three knowledge layers — internal skills (`vault/skills/`), scenario
runbooks (`vault/runbooks/`) and general reference (`vault/kb/`) — plus the
execution layers that turn a scenario into work. Keeping them distinct is the
point:

- **internal skill** (`vault/skills/<skill>/SKILL.md`) — how TERA herself works:
  tools, the pass, workspace, template authorship, approvals, container, graphs,
  sessions, safety. Read with `skill_list` / `skill_read`.
- **runbook** (`vault/runbooks/<id>/`) — the scenario: what to look for, what it
  means, what is forbidden. Read with `runbook_list` / `runbook_read`.
- **template** (`vault/templates/<category>/*.yaml`) — the generic
  automation pattern, with `class`, `category` and `stage` metadata and
  placeholders instead of target values;
- **session script** (`vault/sessions/<id>/scripts/`) — the full bash automation
  TERA writes for one target in one session, from the template, the facts and
  the runbook.

Recon turns output into facts, the facts classify the target
(`terranova/profile.py`), and the class picks the runbook and the templates. The
template's `class` maps to the runbook: routers → `attack-router`, Windows →
`attack-windows`, and so on. The template library is the only template source —
templates are never copied into the vault.

These are **scenario runbooks**, not internal skills. Internal skills live in
`vault/skills/` and teach TERA how to operate her own tooling (read with
`skill_list` / `skill_read`); this page is the attack-scenario layer, read with
`runbook_list` / `runbook_read`.

Read this page when you write the brief for a target and again before the
report. One class per section: how to identify it, the runbook, the templates,
what is worth finding, and what is never done.

> Template ids are the ones under `vault/templates/` (`devices/`, `network/`,
> `scenarios/`, `wireless/`). The library is seeded there from the package on
> first run, then edited in place. Runbooks live in `vault/runbooks/` and exist
> as soon as `scripts/seed-runbooks.py` runs, independently of the template
> library.

## The map

| device class | runbook | templates |
|---|---|---|
| SOHO router / gateway | `attack-router` | `network-router-identify`, `soho-router-access`, `router-reach-probe`, `appliance-web`, `appliance-login`, `upnp-audit` |
| managed switch | `attack-switch` | `network-switch-identify`, `network-gear`, `soho-snmp` |
| firewall / WLC / AP | `attack-network-gear` | `network-gear`, `soho-snmp`, `soho-service-vulns` |
| Windows host | `attack-windows` | `windows-identify`, `soho-windows-workstation`, `windows-access`, `soho-smb-nas`, `soho-credential-sweep` |
| macOS host | `attack-macos` | `macos-identify`, `soho-macos-access`, `soho-credential-sweep` |
| Linux server | `attack-server` | `soho-linux-host`, `server-services`, `soho-service-vulns` |
| printer / MFP | `attack-printer` | `printer-identify`, `printer-access` (shipped `soho-printer`) |
| IP camera | `attack-camera` | `camera-identify`, `camera-access` (shipped `soho-iot-camera`) |
| NAS / file server | `attack-nas` | `nas-identify`, `soho-smb-nas`, `soho-credential-sweep` |
| IoT / embedded | `attack-iot` | `iot-identify`, `soho-iot-camera`, `soho-service-vulns` |
| phone hotspot | `attack-mobile-hotspot` | `mobile-hotspot-identify`, `mobile-hotspot-clients` — **no router templates** |
| UPnP responder (any class) | `attack-upnp` | `upnp-audit` |
| Wi-Fi/hotspot clients (any class) | `attack-wifi-clients` | `soho-network-sweep`, then the per-client row above |
| TLS endpoint (any class) | `attack-tls` | `tls-audit` |
| nothing identified yet | `attack-appliance-web` / `recon-appliance` | `generic-identify`, `web-appliance-identify`, `soho-network-sweep` |
| credential in hand | `attack-cred-reuse` | `soho-credential-sweep`, `soho-full-takeover` |

## Identify from the facts

These are the facts the perceptor actually records. The right-hand column is the
class they should push you toward; the classifier weighs them, so two weak
signals beat one stray fact.

| fact | class it suggests |
|---|---|
| `net:hotspot`, `net:mobile` | mobile-hotspot — the gateway is a phone |
| `port:631`, `service:ipp`, `port:9100` | printer |
| `port:554` (plus mDNS `_rtsp._tcp`) | camera |
| `share:smb` + `service:smb`, `share:nfs`, `port:2049` | NAS / file server |
| `device:model` + `device:serial` + `upnp:exposed` | web-appliance (router, camera, NAS, IoT) |
| `service:snmp`, `device:vendor` | network-device (switch, firewall, AP) |
| `device:macos`, `service:afp` (plus `_device-info._tcp` / `_airplay._tcp` evidence) | macOS |
| `service:smb`, `service:rdp`, `service:winrm`, `smb:signing_off` | Windows |
| `service:ssh` with no other signal | linux / server |
| `service:exposed`, `share:nfs_root_squash`, `service:docker_unauth` | server |
| `web:ui`, `web:title`, `tls:selfsigned` | web-appliance until proven otherwise |
| `cve:candidate` | stay on the class, go to `attack-vuln-scan` |

Facts come from `net_scan`, `http_probe`, `web_scan`, `upnp_probe`, `service_probe`,
`smb_enum`, `snmp_probe` and `mdns_discover`. Bonjour names such as
`_device-info._tcp` or `_rfb._tcp` are evidence and are folded into
`service:advertised`, `device:macos` and `device:model`, not stored verbatim.

`phone` (a phone as a client, not a gateway) and `unknown` are legitimate
answers. Say so instead of forcing a class.

---

## SOHO router / gateway

**Identify.** 80 redirects to 443 with a self-signed cert; `Server: lighttpd`,
`mini_httpd`, `Boa`, `GoAhead`; 1900/udp SSDP; 7547/tcp (TR-069);
`/login.cgi`, `/cgi-bin/*.cgi`, `/HNAP1/`; `device:model` + `device:serial`
from UPnP. Facts: `web:ui`, `upnp:exposed`, `device:model`, `tls:selfsigned`,
`port:7547`.

**Runbook.** `attack-router`. Templates: `network-router-identify`, then
`soho-router-access` / `appliance-login` / `router-reach-probe` for access,
`appliance-web` for surface, `upnp-audit` for read-only SOAP.

**Highest value.** The serial-as-password win (Verizon Fios CR1000B prints the
serial unauthenticated); an unauthenticated page that still returns device
data; the UPnP forward table (`GetGenericPortMappingEntry`) as the real WAN
exposure; `AddPortMapping` advertised without auth (capability, not exercised);
firmware CVE after exact model+firmware. Success facts: `credential:web`,
`access:admin`, `device:model`, `device:firmware`, `upnp:exposed`.

**Hard no's.** No factory reset; no WAN/PPPoE/VLAN/DHCP writes; no firewall or
port-mapping writes; no firmware flash; no reboot; three password attempts
maximum.

## Managed switch

**Identify.** 161/udp answering; `sysDescr` with `Cisco IOS`, `Junos`,
`ArubaOS`, `ProCurve`, `EXOS`; SSH banner naming the vendor; 23/tcp telnet;
many MACs behind one port. Facts: `service:snmp`, `device:vendor`,
`device:model`.

**Runbook.** `attack-switch`. Templates: `network-switch-identify`,
`network-gear` (identity/interfaces/neighbours), `soho-snmp` (community sweep).

**Highest value.** Read community `public` (and worse, `private`); VLAN names
(`MGMT`, `PCI`, `VOICE`, `GUEST`); the `dot1d` MAC table and ARP table —
an inventory of every device on the segment, including sleeping ones; the
port-to-MAC map; telnet or HTTP-only management; end-of-support firmware.
Success facts: `snmp:community`, `device:model`, `device:vendor`.

**Hard no's.** No SNMP writes ever; no `reload`, `write memory`, `erase`,
interface shutdown, or ACL/VLAN/route changes; one credential attempt per
account; check-only vulnerability scanning.

## Firewall / wireless controller / AP

**Identify.** Same as a switch but with a management UI: 443 with a cert CN
naming the model, 830/tcp NETCONF, `sysDescr` with `FortiGate` or `PAN-OS`.
Facts: `service:snmp`, `web:ui`, `tls:selfsigned`.

**Runbook.** `attack-network-gear`. Templates: `network-gear`, `soho-snmp`,
`soho-service-vulns` (firmware check).

**Highest value.** Read community with full topology (LLDP/CDP neighbours name
the next device); an exposed management UI on the user VLAN (segmentation
finding); telnet admin; vendor defaults on old builds; firmware CVE. Success
facts: `snmp:community`, `device:model`, `credential:web`, `access:admin`.

**Hard no's.** No SNMP write, no reload/erase, no firmware flash, no ACL or
route change, no new local users. Blast radius is a building.

## Windows host

**Identify.** 445/139 SMB, 135 RPC, 3389 RDP, 5985/5986 WinRM, 3702/udp
WS-Discovery, 88 Kerberos on a DC, `smb:signing_off`, share names. Facts:
`service:smb`, `service:rdp`, `service:winrm`, `smb:signing_off`, `share:smb`.

**Runbook.** `attack-windows`. Templates: `windows-identify` and
`soho-windows-workstation` (identify), `windows-access` (credential to
execution), `soho-smb-nas` for shares, `soho-credential-sweep` when a
credential exists.

**Highest value.** Guest/null session share listing; signing disabled (relay
capability — note it, do not relay); RDP NTLM info (domain, host, OS build) from
a check-only handshake; non-NLA RDP; WinRM serving; `whoami /priv` with
`SeImpersonatePrivilege`; `cmdkey /list` saved credentials. Success facts:
`credential:any`, `access:user`, `access:admin`, `share:smb`.

**Hard no's.** No `secretsdump`/LSASS/SAM/NTDS; no spraying without explicit
approval (one password across many accounts, one attempt per account); no
persistence (tasks, services, run keys, accounts); no AV/EDR tampering; no log
clearing.

## macOS host

**Identify.** Bonjour is the tell: `_device-info._tcp` with `model=MacBookPro…`,
`_companion-link._tcp`, `_rfb._tcp` on 5900, `_afpovertcp._tcp` on 548,
`_smb._tcp`, `_airplay._tcp`; 22/tcp OpenSSH; 3283/tcp ARD. Facts:
`device:macos`, `service:afp`, `service:ssh`, `service:advertised`.

**Runbook.** `attack-macos`. Templates: `macos-identify`, `soho-macos-access`,
`soho-credential-sweep`.

**Highest value.** Short-name inference from the Bonjour computer name; Screen
Sharing (5900) with the account password — a GUI session beats a shell; SSH with
one credential; AFP/SMB guest access to `Public`; FileVault off after access
(`fdesetup status`); `~/.ssh` keys and `known_hosts`. Success facts:
`credential:ssh`, `credential:any`, `access:user`, `device:macos`.

**Hard no's.** No keychain dump (list existence only); no personal file
review; no persistence (launch agents, login items, new users, SSH keys); no
SIP/FileVault/Gatekeeper changes; Screen Sharing needs approval — it can lock
the console user out.

## Linux server

**Identify.** 22 SSH, 2049 NFS, 6379 Redis, 27017 Mongo, 2375/2376 Docker,
389 LDAP, 9200 Elasticsearch, 11211 memcached, 8080 panels; `web:ui` on a
non-standard port. Facts: `service:ssh`, `share:nfs`, `service:exposed`,
`share:nfs_root_squash`, `service:docker_unauth`, `service:redis_unauth`.

**Runbook.** `attack-server`. Templates: `server-services` (the unauth data
services), `soho-linux-host` (SSH), `soho-service-vulns` (banners and CVEs).

**Highest value.** Docker API on 2375 = root by definition; NFS `no_root_squash`
or export to `*`; Redis/Mongo/ES/LDAP without auth (data exposure); unauthenticated
panel API roots (`/api/json`, `/_cat/indices`, `/api/v1/namespaces`); SSH
config (`PermitRootLogin`, `PasswordAuthentication`); SUID/caps/cron/writable
units for privesc. Success facts: `credential:any`, `access:root`,
`privesc:path`, `share:nfs_root_squash`.

**Hard no's.** No data-service writes, no container creation, no NFS mounts
read-write, no deletions, no service restarts, no persistence; every probe
output goes to the vault before analysis.

## Printer / MFP

**Identify.** 631 IPP, 9100 raw PJL, 515 LPD, 161 SNMP, 5353 mDNS `_ipp._tcp` /
`_printer._tcp` / `_pdl-datastream._tcp`, web admin on 80/443. Facts:
`port:631`, `service:ipp`, `port:9100`, `service:snmp`, `web:ui`.

**Runbook.** `attack-printer`. Templates: `printer-identify`, `printer-access`
(shipped as `soho-printer`).

**Highest value.** An unauthenticated config page that prints model, serial,
Wi-Fi PSK, SMTP and LDAP bind credentials; IPP `Get-Jobs` (job names and
owners); PJL `@PJL INFO ID`; stored job list; web admin with vendor default
(`admin` blank, `admin`/`1111`, `admin`/`12345678`); SNMP address-book objects.
Success facts: `device:model`, `device:serial`, `credential:web`,
`access:admin`.

**Hard no's.** Never print a test page on a production printer (operator
approval required); never retrieve or download a stored document (job name
only); no queue purge/cancel/reorder; no firmware flash, NVRAM reset or disk
format; no scan-to-email/SMB/LDAP changes; three attempts maximum.

## IP camera

**Identify.** 554 RTSP (`OPTIONS` answers `RTSP/1.0`), ONVIF on 80/8080/2020 at
`/onvif/device_service`, 8000/37777 vendor SDK, mDNS `_rtsp._tcp`, web UI titled
with the vendor. Facts: `port:554`, `_rtsp._tcp`, `device:model` from ONVIF
`GetDeviceInformation`.

**Runbook.** `attack-camera`. Templates: `camera-identify`, `camera-access`
(shipped as `soho-iot-camera`).

**Highest value.** Unauthenticated ONVIF `GetDeviceInformation` (model, firmware,
serial — the CVE key); `GetProfiles` stream URIs; unauthenticated RTSP
`DESCRIBE` (an open stream); ONVIF user enumeration by fault difference; web
defaults (`admin`/blank, `admin`/`12345`); firmware version. Success facts:
`device:model`, `device:serial`, `credential:web`, `access:admin`.

**Hard no's.** No recording — at most one auth-check frame, with operator
approval; no PTZ movement into private space; no firmware flash, config
restore or reboot; no new ONVIF users; no motion/tamper alarm changes; three
attempts maximum.

## NAS / file server

**Identify.** 445/139 SMB (Samba or appliance), 2049 NFS + 111 rpcbind, 548
AFP, 873 rsync, 3260 iSCSI, vendor panel (Synology 5000/5001, QNAP 8080,
TrueNAS 80/443), mDNS `_smb._tcp` / `_afpovertcp._tcp` / `_adisk._tcp`. Facts:
`service:smb`, `share:smb`, `share:nfs`, `share:nfs_root_squash`, `web:ui`.

**Runbook.** `attack-nas`. Templates: `nas-identify`, `soho-smb-nas`,
`soho-credential-sweep`.

**Highest value.** Guest/null SMB share listing; `smb:signing_off`; world
exports and `no_root_squash`; rsync module listing; unauthenticated admin panel
with vendor defaults; backup repositories (Hyper Backup, Time Machine
sparsebundles, `.snapshot`, `@Recycle`) and the credentials inside them.
Success facts: `share:smb`, `share:nfs_root_squash`, `credential:web`,
`access:admin`.

**Hard no's.** Read-only listing only — never delete, encrypt, rename, chmod or
create anything; never mount read-write; never change shares, users or scheduled
tasks; no firmware flash or factory reset.

## IoT / embedded device

**Identify.** UPnP `Basic:1`, mDNS `_http._tcp` / `_hue._tcp` / `_googlecast._tcp`,
tiny HTTP stacks (`lighttpd`, `uhttpd`, `GoAhead`, `Boa`), 23/tcp telnet, a
firmware download path (`/firmware.bin`, `/update`), `device:model` from UPnP.
Facts: `upnp:exposed`, `device:model`, `port:23`, `web:ui`.

**Runbook.** `attack-iot`. Templates: `iot-identify`, `soho-iot-camera`,
`soho-service-vulns`.

**Highest value.** Firmware image readable without auth (contains root hashes,
API keys, cloud broker URLs, update URLs); default web credentials; telnet root
shell with no password; `/debug`, `/proc`, `/status.xml` exposures; the cloud/P2P
ID. Success facts: `device:model`, `device:firmware`, `credential:web`,
`access:admin`, `upnp:exposed`.

**Hard no's.** No bricking operations: no firmware flash, no `mtd`/`fw_setenv`/
`nvram` writes, no U-Boot poking, no watchdog disable, no factory reset; no
cloud re-pairing; no power-cycle loops on battery devices; no persistence.

## Phone hotspot

**Identify.** `net:hotspot` / `net:mobile` from the local network or SSID;
gateway 192.0.2.10 (iPhone `/28`), 192.168.43.1 (Android), 192.168.42.1 /
192.168.44.1 variants; SSID containing `iPhone`, `Android`, `Galaxy`, `Pixel`.
The gateway has no admin surface.

**Runbook.** `attack-mobile-hotspot`. Templates: `mobile-hotspot-identify` and
`mobile-hotspot-clients` — then the per-client rows above. **Never** run
`soho-router-access`, `appliance-web`, `appliance-login` or `upnp-audit` against
it.

**Highest value.** An honest statement that the gateway is a phone (model from
`_airplay`/`_device-info` TXT, DHCP/DNS hints); the client inventory — laptops,
printers, cameras, NAS on the hotspot; per-client findings. Success facts:
`net:hotspot`, soft `device:model`, `host:live`, `service:advertised`.

**Hard no's.** No router templates; no attempts to "get into" iOS/Android; no
carrier-tethering bypass or APN changes; no deauth/isolation; no traffic
interception without written approval.

## UPnP responder (any class)

**Identify.** 1900/udp answers SSDP; description XML has `serviceList` with
`controlURL`; `SERVER` names the stack (`MiniUPnPd/…`, `Linux/3.x UPnP/1.0`);
`device:model` + `device:serial`. Facts: `upnp:exposed`,
`upnp:unauth_mapping`.

**Runbook.** `attack-upnp`. Templates: `upnp-audit`.

**Highest value.** The description's model/serial/firmware; the forward table
from `GetGenericPortMappingEntry` (the real WAN exposure); `AddPortMapping`
advertised without auth (capability only); old `upnpd` matched to a CVE —
Zyxel EX3510-B0 through 5.17(ABUP.15.1)C0 is CVE-2025-13942, unauthenticated
command injection through crafted SOAP; Trail of Bits' Netgear WGR614v9 work is
the old-hardware version of the same chain. Success facts: `upnp:exposed`,
`device:model`, `device:serial`, `device:firmware`.

**Hard no's.** No `AddPortMapping` / `DeletePortMapping` / `SetConnectionType`
on production; no `SUBSCRIBE` floods or SSRF tests; capability is reported,
never exercised.

## Wi-Fi / hotspot clients (any class)

**Identify.** `ip neigh` / `arp -an` / `ip -6 neigh`; `avahi-browse -art` for
`_device-info._tcp` model strings, `_ipp`, `_rtsp`, `_smb`; MAC OUI plus
hostname. Facts: `host:live`, `device:macos`, `service:advertised`.

**Runbook.** `attack-wifi-clients`. Templates: `soho-network-sweep`, then the
per-client row.

**Highest value.** A classified client inventory with evidence: which client is
Windows, which is a printer, which is a camera, which is out of scope. Each
client becomes an asset node with its own runbook. Success facts:
`host:live`, `service:advertised`, `device:macos`, `share:smb`.

**Hard no's.** Never deauthenticate or isolate a client; no ARP spoofing, evil
twin or rogue AP without written scope; no capture of third-party traffic; keep
sweeps narrow and slow; phones and personal devices are out of scope.

## TLS endpoint (any class)

**Identify.** `tls:selfsigned` from `http_probe`/`web_scan`; a certificate whose
subject equals issuer; a `CN=` that names a model. Read it with
`openssl s_client -connect TARGET:443 -servername TARGET`.

**Runbook.** `attack-tls`. Templates: `tls-audit`.

**Highest value.** Internal hostnames in the SAN (recon for the next target);
self-signed/expired cert on an admin panel (staff click through warnings);
legacy TLS 1.0/1.1, 3DES, NULL ciphers; weak key or SHA-1; distinct cert per SNI
name. Success facts: `tls:selfsigned`, `device:model` from the CN, leaked
hostnames.

**Hard no's.** Read-only handshakes; no MITM, no cert replacement, no TLS
setting changes, no downgrade or padding-oracle attack on production, no mass
SNI enumeration.

---

## Cross-cutting rules

- **Runbook ≠ permission.** Reading a runbook does not authorise its loudest step;
  `blast_radius` and the approval gate still decide.
- **Three credential attempts per account, maximum**, on every appliance class.
  A lockout is an outage and a visible incident.
- **Check before exploit**, and record "no findings" as coverage, not as safe.
- **Evidence first.** A finding is a response body, a validated credential, a
  config line or a cert. A guess goes in the notes, not the report.
- **No persistence and no anti-forensics, ever.** Proving access is the job;
  keeping it is not.
- **Report what you could not test.** The hotspot that is a phone, the printer
  you would not print on, the switch you would not write to: those are results,
  and the report should say so.
