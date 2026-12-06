---
name: attack-wifi-clients
phase: attack
description: find and classify the clients on a Wi-Fi network, never deauth
requires: [host:live]
tools: [run_command, net_scan, http_probe, smb_enum, vault_write]
noise: low
blast_radius: low
---

# Attack — clients on a Wi-Fi network

On a Wi-Fi LAN the access point is the least interesting host. The clients are
laptops with credentials, phones with mail tokens, printers with stored jobs and
cameras with default passwords. Find them without breaking anyone's connection:
the neighbor table and mDNS already know most of them.

This is also the runbook for **hotspots**: when `net:hotspot` is set, the
gateway is a phone and the clients are the whole attack surface.

## Discovery that does not hurt

Do these in order. Each is quieter than the next.

1. **Neighbor table.** `ip neigh` (v4) and `ip -6 neigh` (v6, including
   link-local) — every device this host has exchanged packets with. On IPv6 the
   MAC is in the link-local neighbor cache even without DHCP.
2. **ARP table.** `arp -an` — same data with the OUI visible. Old entries are
   free history.
3. **mDNS/Bonjour.** `avahi-browse -art` (or `dns-sd -B _services._dns-sd._udp
   local`) lists services and, in the TXT records, the *model*:
   `_device-info._tcp` gives `model=MacBookPro18,3`, `_companion-link._tcp`
   identifies Apple handoff, `_ipp._tcp` is a printer, `_rtsp._tcp` a camera,
   `_smb._tcp` a NAS, `_googlecast._tcp` a TV.
4. **SSDP.** a quiet M-SEARCH on 1900 finds UPnP devices that do not advertise
   over mDNS.
5. **Targeted probe.** Only for a client you have already classified: an HTTP
   probe to a printer, an SMB connect to a Windows host. Not a sweep.
6. **Ping sweep.** `net_scan` — last resort, the noisiest option, and on a
   battery device it is rude. Ask before doing it to a whole /24.

## Classify from MAC and name

A MAC OUI plus a hostname is usually enough:

| clue | class |
|---|---|
| Apple OUI + `_companion-link` / `model=MacBookPro` | macOS |
| Apple OUI + `model=iPhone` | phone (out of scope) |
| Intel/Realtek/Dell + `DESKTOP-XXXX` / `LAPTOP-XXXX` | Windows |
| Apple/Intel + `_smb._tcp` and no `_companion-link` | a Mac or a NAS |
| Canon/HP/Brother/Epson + `_ipp._tcp` | printer |
| Hikvision/Dahua/Axis OUI + `_rtsp._tcp` | camera |
| Espressif/Tuya/Shelly OUI + `_http._tcp` | IoT |
| Synology/QNAP OUI + `_smb._tcp` | NAS |

mDNS TXT records are the single best source: they are the device's own claim
about what it is, and phones/laptops emit them without prompting.

## Decision tree

```
Do you have a client list?
├── no  -> ip neigh, arp -an, avahi-browse -art. Wait one minute, look again.
└── yes
    ├── drop broadcast/AP/multicast entries and the gateway
    ├── classify by OUI + advertised service + hostname
    ├── hand each client to its runbook:
    │     windows-identify / soho-windows-workstation
    │     macos-identify / soho-macos-access
    │     soho-linux-host
    │     soho-printer
    │     soho-iot-camera
    │     soho-smb-nas
    └── record the asset tree before probing any client
```

## Success facts

`host:live`, `device:macos`, `service:advertised`, `share:smb`, `web:ui` and a
per-client inventory in the vault. The deliverable is a classified client list
with evidence, not a count of packets.

## OS from behaviour, without touching

| clue | likely class |
|---|---|
| mDNS `_companion-link` or `_airplay` | Apple (Mac, iPhone, iPad, TV) |
| 3389 or 445 open, NTLM in responses | Windows |
| `_smb._tcp` and `_afpovertcp._tcp` on one host | macOS |
| 22 open, `_workstation._tcp` advertised | Linux |
| hostname `DESKTOP-` or `LAPTOP-` | Windows default name |
| hostname `android-` / `iPhone` / `Galaxy` | phone — out of scope |
| OUI Espressif/Tuya/Shelly | IoT |

This is passive. Do not probe a client to prove a guess; if the classification
is uncertain, record it as uncertain and move on.

## Rules

- **Never deauthenticate or isolate a client.** That is an availability attack,
  it is loud, and it is out of scope for an assessment.
- **No ARP spoofing, no evil twin, no rogue AP, no MITM** without explicit
  operator approval and a written scope for it.
- No traffic capture of third-party clients. Discovery is metadata, not content.
- Do not scan guest devices that are not in scope — a stranger's phone on a
  café Wi-Fi is not a target.
- Keep sweeps narrow and slow: a /28 hotspot, a handful of known IPs. Battery
  devices and cheap APs do not enjoy scans.
- No persistence, no changes to any client's configuration.
- Record, do not act, when you find a phone or a personal device: it is a
  privacy boundary, not a technical one.

## Workflows

- `discover` — build the client list from metadata
- `classify` — turn the list into per-class assets and hand off
