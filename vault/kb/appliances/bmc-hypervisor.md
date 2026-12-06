---
type: kb
title: "Appliance KB — BMC/out-of-band and hypervisors"
created: 2026-12-06
updated: 2026-12-06
tags: [kb, appliances, bmc, ipmi, redfish, idrac, ilo, esxi, proxmox]
---

# BMC / out-of-band and hypervisors

A baseboard management controller (BMC) is a computer inside the computer: it
has its own network stack, web UI, IPMI stack and often a KVM. A hypervisor is
the host OS that runs the guests. Both are high-value because compromising
either gives control of every workload on the machine, and both are frequently
on a management VLAN that is less monitored than the data plane.

## Summary

- BMC: 443/80 web, 623/udp IPMI, 5900/5901 KVM, 5988/5989 CIM, 22 SSH.
- Hypervisor: ESXi 443/902, vCenter 443, Proxmox 8006, Hyper-V WinRM
  5985/5986, SSH 22.
- Fingerprint a BMC from the unauthenticated Redfish service root and the IPMI
  version; a hypervisor from the SOAP WSDL, `/ui`, or the Proxmox version API.
- Verified BMC defaults exist (iDRAC `root`/`calvin`, XCC
  `USERID`/`PASSW0RD`, pre-2020 Supermicro `ADMIN`/`ADMIN`). Hypervisors and
  vCenter have no shipped default: the password is set at install/deploy.
- No power action, no reset, no VM lifecycle change, no host configuration.

## Ports and management interfaces

| port | service | what it gives |
|---|---|---|
| 443/80 | BMC web | iDRAC / iLO / XCC / Supermicro UI |
| 623/udp | IPMI 2.0 | device ID, channel auth, RAKP handshake |
| 5900/5901 | KVM | remote console (VNC-derived) |
| 5988/5989 | CIM / WS-MAN | host management, often unauthenticated |
| 22 | SSH | BMC or hypervisor shell |
| 902 | ESXi | vSphere Client / hostd |
| 8006 | Proxmox VE | web UI and API |
| 5985/5986 | WinRM | Hyper-V host management |

Redfish is specified by [DMTF](https://www.dmtf.org/standards/redfish); IPMI
2.0 by [Intel](https://www.intel.com/content/www/us/en/products/docs/servers/ipmi/ipmi-home.html).

## Version fingerprinting

**BMC**

1. `GET /redfish/v1/` is unauthenticated by design. The JSON carries `Vendor`,
   `Product`, `FirmwareVersion` and the service root links. This is the single
   best fingerprint and it is read-only.
2. `nmap -sU -p623 --script ipmi-version` returns the IPMI version and, with
   `ipmi-cipher-zero`, whether cipher suite 0 is accepted.
3. The web title and login page name the product: iDRAC, iLO, XClarity,
   Supermicro. A 401 is evidence; it is not a credential.

**Hypervisor**

1. ESXi/vCenter: `GET https://TARGET/sdk/vimService.wsdl` and `/ui/` —
   unauthenticated and product-specific. vCenter redirects `/ui` to the SSO
   login.
2. Proxmox: `GET https://TARGET:8006/api2/json/version` returns release,
   repository id and kernel without authentication.
3. Hyper-V: WinRM on 5985/5986 plus the host's certificate subject usually
   identifies it; the OS version comes from SMB/WinRM, not from a web page.

## Default credential policy

| platform | default | source |
|---|---|---|
| Dell iDRAC | `root` / `calvin`, or the unique password on the system tag on newer generations | [Dell KB 000133536](https://www.dell.com/support/kbdoc/en-us/000133536/poweredge-idrac-default-username-and-password-guide) |
| Lenovo XCC | `USERID` / `PASSW0RD` (zero, not letter O); forced change on first access | [Lenovo HT509738](https://support.lenovo.com/us/en/solutions/ht509738) |
| Supermicro (pre-2020) | `ADMIN` / `ADMIN`; 2020+ boards use a unique password | [Supermicro FAQ 45394](https://www.supermicro.com/support/faqs/faq.cfm?faq=45394) |
| HPE iLO | `Administrator` plus a unique password on the tag (Gen8+); older iLO had documented defaults — check HPE's guide for the generation | HPE iLO documentation |

ESXi, vCenter, Proxmox and Hyper-V have no shipped default: the installer or
deploy wizard sets the root/SSO password. A host that still answers to a
documented lab default is misconfigured, and that is the finding.

## Well-documented CVEs

| CVE | product | why it matters |
|---|---|---|
| [CVE-2017-12542](https://nvd.nist.gov/vuln/detail/CVE-2017-12542) | HPE iLO 4 (< 2.53) | authentication bypass and code execution; used to install the iLOBleed rootkit. [HPE bulletin](https://support.hpe.com/hpesc/public/docDisplay?docId=sd00001284en_us). |
| [CVE-2013-4786](https://nvd.nist.gov/vuln/detail/CVE-2013-4786) | IPMI 2.0 RAKP | the BMC returns a password hash to any client; offline cracking follows. A protocol design flaw, not a patchable bug. |
| [CVE-2021-21974](https://nvd.nist.gov/vuln/detail/CVE-2021-21974) | ESXi OpenSLP | heap overflow used by ESXiArgs ransomware; [VMware ESXiArgs Q&A](https://www.vmware.com/docs/esxiargs-questions-answers). |
| [CVE-2021-22005](https://nvd.nist.gov/vuln/detail/CVE-2021-22005) | vCenter | unauthenticated file upload to the analytics service. |
| [CVE-2023-34048](https://nvd.nist.gov/vuln/detail/CVE-2023-34048) | vCenter DCERPC | out-of-bounds write with network access; critical. |
| [CVE-2024-37085](https://nvd.nist.gov/vuln/detail/CVE-2024-37085) | ESXi AD integration | an AD group re-creation gives full host access when the host uses AD. |

## Safe checks

- Redfish: `GET` only. Never `Reset`, `ForceRestart`, `SetBootDevice` or
  `VirtualMedia.Insert`.
- IPMI: version and cipher discovery only. Do not send `chassis power`,
  `raw 0x00 0x02` or any state-changing command. Do not crack the RAKP hash
  without explicit operator approval.
- Hypervisor: do not power on/off a VM, create/delete a snapshot, change a
  datastore, or edit host networking.
- CIM/WS-MAN on 5988 is often unauthenticated; read the class list, do not
  invoke a method.

## Lockout

BMCs lock the account after a small number of failures (often three to five)
and the lock is visible to the server owner. vCenter SSO and ESXi root have
their own lockout counters, and a locked ESXi root can require a reboot to
clear. Treat three attempts as the ceiling, prefer the tag password over a
default, and stop at the first lock message.
