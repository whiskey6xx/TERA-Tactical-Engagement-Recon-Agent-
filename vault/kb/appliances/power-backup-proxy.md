---
type: kb
title: "Appliance KB — power, backup, mail and proxy appliances"
created: 2026-12-06
updated: 2026-12-06
tags: [kb, appliances, ups, pdu, apc, eaton, veeam, barracuda, exchange, squid]
---

# Power, backup, mail and proxy appliances

This note covers the appliances that are neither network edge nor storage: UPS
and PDU management cards, backup servers, mail gateways and forward proxies.
They share a shape — a web admin, a management protocol, a vendor default that
may never have been changed — and a consequence: a wrong write here is an
outage or a data-loss event, not a failed login.

## Summary

- UPS/PDU: SNMP 161/udp, web 80/443, legacy CLI 21/22/23. APC NMC default is
  `apc`/`apc`.
- Veeam: 9392 (B&R) and 9419 (REST API). Barracuda ESG: 8000/443. Exchange:
  443/25. Squid: 3128/8080.
- Fingerprint from SNMP `sysDescr`/`sysObjectID`, the web title, and the
  product's unauthenticated version endpoint.
- Never switch an outlet, schedule a shutdown, start/delete a backup job,
  release mail from quarantine, or change a proxy ACL.
- Three credential attempts is the ceiling everywhere in this class.

## UPS and PDU management cards

| port | service | what it gives |
|---|---|---|
| 161/udp | SNMP | model, firmware, battery/load state, outlet state |
| 80/443 | web NMC | status, configuration, outlet control |
| 21/22/23 | FTP/SSH/Telnet | legacy CLI, firmware and config transfer |
| 162/udp | SNMP traps | alert destination (configurable) |

Fingerprint: `sysDescr` and `sysObjectID` name the vendor and model; APC is
`1.3.6.1.4.1.318`, Eaton `1.3.6.1.4.1.534`. The NMC web title and the
`/Forms/login1` or vendor status page confirm it. Read the UPS MIB for battery
and load state — it is the operational evidence, not the exploit.

Default policy: the APC Network Management Card ships `apc`/`apc` and asks for a
change at first login ([APC NMC user
guide](https://www.apc.com/library/SCHNEIDER_ELECTRIC/ITB/ASEAN/ITB_JAPAN/FA53436/PMAR-96DHBM_R6_JA.pdf)).
Eaton defaults are published per model in Eaton's user guide; do not assume the
APC pair. A card still on `apc`/`apc` is a finding. Because `web_crack`'s
built-in vendor table does not include APC, test that one pair with an explicit
`web_login` and stop; do not feed it a wordlist.

Well-documented CVEs: the TLStorm pair on APC Smart-UPS — 
[CVE-2022-22805](https://nvd.nist.gov/vuln/detail/CVE-2022-22805) (TLS memory
corruption) and
[CVE-2022-22806](https://nvd.nist.gov/vuln/detail/CVE-2022-22806) (TLS
authentication bypass leading to firmware RCE). APC's own FAQ describes the
chain ([APC FAQ
000234310](https://www.apc.com/jp/ja/faqs/FAQ000234310/)).

Safe checks: SNMP `get` only, never `set`; web GET only; never an outlet
`Off`/`Reboot`, never a scheduled shutdown, never a firmware upload. A UPS
power action takes down everything behind it.

## Backup appliances

Veeam Backup & Replication listens on 9392 (B&R console) and 9419 (REST API);
Enterprise Manager adds 9080/9443. There is no shipped default — it
authenticates against Windows/AD accounts, and an AD lockout is the risk.

| CVE | product | why it matters |
|---|---|---|
| [CVE-2024-40711](https://nvd.nist.gov/vuln/detail/CVE-2024-40711) | Veeam B&R | unauthenticated deserialization leading to remote code execution. |
| [CVE-2023-27532](https://nvd.nist.gov/vuln/detail/CVE-2023-27532) | Veeam B&R | credential disclosure from the backup infrastructure service. |

Safe checks: `GET /api/v1/serverInfo` returns `401` unauthenticated and names
the API; the login page names the version. Do not start, stop, delete or
restore a job, and do not browse a restore point — backup contents are the
crown jewels.

## Mail gateways

Barracuda Email Security Gateway exposes 8000/443 for the admin UI and 25/587
for mail. The 2023 campaign exploited
[CVE-2023-2868](https://nvd.nist.gov/vuln/detail/CVE-2023-2868): a malicious
`.tar` attachment led to command execution on the appliance. The vendor
advisory is the authoritative source; treat a version in the affected range as
a candidate until confirmed.

Exchange is not a single appliance but behaves like one from the edge: 443 for
OWA/ECP, 25 for SMTP. ProxyLogon
([CVE-2021-26855](https://nvd.nist.gov/vuln/detail/CVE-2021-26855) and the
chain) and ProxyShell
([CVE-2021-34473](https://nvd.nist.gov/vuln/detail/CVE-2021-34473),
[CVE-2021-34523](https://nvd.nist.gov/vuln/detail/CVE-2021-34523),
[CVE-2021-31207](https://nvd.nist.gov/vuln/detail/CVE-2021-31207)) are the
canonical edge RCEs. Exchange authenticates against AD, so there is no local
default.

Safe checks: do not send mail, do not release or delete quarantined messages,
do not change a transport rule or recipient. A mail gateway holds message
content; enumeration is a privacy issue.

## Forward proxies

Squid listens on 3128/8080. It has no built-in default account: the risk is a
missing or wrong ACL, which makes it an open proxy. Prove it without leaving
the target: `curl -x http://TARGET:3128 http://127.0.0.1/` — a `200`, `400` or
`403` response shows the proxy processed the request. Do not use it to fetch
external content, and do not change `squid.conf`.

## Lockout

UPS/PDU cards, backup consoles, mail gateways and AD-backed Exchange all lock
accounts after a small number of failures, and the lock is visible to the
owner. Three attempts is the ceiling; one explicit pair is better than a list.
