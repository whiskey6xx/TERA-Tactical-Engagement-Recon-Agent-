---
name: bmc-hypervisor
phase: attack
description: identify BMCs (iDRAC/iLO/IPMI/XCC) and hypervisors (ESXi/vCenter/Proxmox/Hyper-V) from management ports, without a power action
requires: [port:443]
tools: [net_scan, http_probe, web_surface, vuln_scan, snmp_probe, cve_lookup, exploit_search, web_crack, web_login]
noise: medium
blast_radius: high
---

# Attack — BMC / out-of-band and hypervisor

A BMC is a computer inside the computer: its own network stack, web UI, IPMI
and KVM. A hypervisor is the host OS that runs the guests. Compromising either
gives control of every workload on the machine, and both often sit on a
management VLAN that is less monitored than the data plane.

Companion note: `kb/appliances/bmc-hypervisor.md`.

## What tells you it is a BMC

| signal | meaning |
|---|---|
| `/redfish/v1/` returns JSON | Redfish BMC (Dell, HPE, Lenovo, Supermicro) |
| 623/udp answers | IPMI 2.0 |
| 5900/5901 open | KVM console |
| 5988/5989 open | CIM / WS-MAN |
| title iDRAC / iLO / XClarity | vendor BMC |
| 443 + 902 | ESXi host |
| 8006 | Proxmox VE |
| 5985/5986 | Hyper-V WinRM |

## Decision tree

```
Is /redfish/v1/ answering?
├── yes -> vendor, product, firmware from the service root
│    ├── 623/udp -> IPMI version + cipher zero (read-only)
│    ├── 5900 -> KVM present; do not connect
│    └── web -> login page; one explicit attempt only
├── no, but 902 + 443 -> ESXi: /sdk/vimService.wsdl, /ui
├── 8006 -> Proxmox: /api2/json/version
└── 5985/5986 -> Hyper-V: WinRM, domain credential
```

## Redfish (BMC) — GET only

`GET /redfish/v1/` needs no authentication and returns `Vendor`, `Product` and
`FirmwareVersion`, plus links to `/Systems`, `/Managers` and `/Chassis`. Read
the service root and the manager resource. Never:

- `POST` a `Reset` / `ForceRestart` / `GracefulShutdown` action;
- `SetBootDevice`, `VirtualMedia.Insert`, or a firmware update;
- create or delete a user, or change an account role.

## IPMI — fingerprint, do not crack

`nmap -sU -p623 --script ipmi-version,ipmi-cipher-zero TARGET` returns the IPMI
version and whether cipher suite 0 is accepted. IPMI 2.0 RAKP (CVE-2013-4786)
hands a password hash to any client; that is a protocol flaw, not a login.
Do not crack the hash without explicit operator approval, and never send
`chassis power` or a raw state-changing command.

## Hypervisor version endpoints

- ESXi/vCenter: `GET /sdk/vimService.wsdl` and `/ui/`. The WSDL names the
  product; vCenter redirects `/ui` to SSO.
- Proxmox: `GET https://TARGET:8006/api2/json/version` returns release and
  kernel without authentication.
- Hyper-V: WinRM port + certificate subject; the OS version comes from
  SMB/WinRM, not a web page.

## Defaults

Verified BMC defaults are in `kb/appliances/appliance-credentials.md`: iDRAC
`root`/`calvin` (or the unique tag password on newer generations), XCC
`USERID`/`PASSW0RD`, pre-2020 Supermicro `ADMIN`/`ADMIN`, HPE iLO
`Administrator` plus the tag password. ESXi, vCenter, Proxmox and Hyper-V have
no shipped default: the deploy wizard sets the password.

One explicit attempt, then stop. BMC accounts lock after a few failures and the
lock is visible to the server owner. A locked ESXi root can need a reboot.

## CVEs

- HPE iLO 4 CVE-2017-12542 — auth bypass / code execution (fixed in 2.53).
- IPMI 2.0 CVE-2013-4786 — RAKP hash disclosure.
- ESXi CVE-2021-21974 — OpenSLP heap overflow, used by ESXiArgs.
- vCenter CVE-2021-22005 — unauthenticated file upload;
  CVE-2023-34048 — DCERPC out-of-bounds write.
- ESXi CVE-2024-37085 — AD group re-creation gives full host access.

`cve_lookup(product=MODEL)` and `vuln_scan` with
`tags="ipmi,idrac,ilo,redfish,vmware,esxi,vcenter,proxmox"`. A candidate is not
a finding until a read-only check confirms the version.

## Success facts

`device:model`, `device:vendor`, `web:ui`, `port:5900`, `port:902`,
`port:8006`, `credential:web`, `access:admin`.

## Rules

- No power action, no reset, no boot-device change, no virtual media.
- No VM power on/off, no snapshot, no datastore or network change.
- No IPMI state-changing command and no hash cracking without approval.
- No BMC user creation or firmware update.
- Treat the BMC and the hypervisor as production infrastructure: read, prove,
  stop.
