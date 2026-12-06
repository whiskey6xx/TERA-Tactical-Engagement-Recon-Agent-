---
name: attack-mobile-hotspot
phase: attack
description: accept that the gateway is a phone, then find the real targets on it
requires: [net:hotspot]
tools: [run_command, http_probe, upnp_probe, net_scan, vault_write]
noise: low
blast_radius: low
---

# Attack — mobile hotspot

The first fact changes everything: on a phone hotspot, the "router" is the
phone. There is no admin page to log into, no vendor default to try, no SOHO
router CVE that applies, and no configuration worth reading. Every router
template aimed at it is wasted work. Accept it, report it, and go find the
clients — they are the actual network.

## How you know, before touching anything

TERA records `net:hotspot` from the local network and SSID. The evidence:

| gateway | hands-out range | almost always |
|---|---|---|
| 172.20.10.1 | 172.20.10.0/28 | iPhone personal hotspot |
| 192.168.43.1 | 192.168.43.0/24 | Android personal hotspot |
| 192.168.42.1 / 192.168.44.1 | same /24 | Android tethering variants |
| SSID contains `iPhone`, `Android`, `Galaxy`, `Pixel`, `hotspot` | — | phone |

An iPhone hands out a `/28` — 14 addresses, tiny network, classic. Android
usually hands out a `/24`. Either way the gateway is the phone and its only
"services" are DHCP, DNS and NAT.

## Identifying the phone anyway

You do not need admin access to prove what the gateway is. Read the responses
it cannot suppress:

- **DHCP** — the gateway, the lease, the domain and the hostname hints.
- **DNS** — some iPhone builds answer for the name `iPhone`, Android for
  `android`; the reverse lookup on the gateway is often empty.
- **mDNS/Bonjour** — `_airplay._tcp` and `_companion-link._tcp` TXT records
  carry the device model (`model=iPhone15,2`, `model=MacBookPro18,3`).
- **HTTP** — port 80 on an iPhone is normally closed; a 200 with `AirTunes` or
  an `AirPlay` `Server` header identifies an Apple device. Android hotspots
  usually close 80 too.
- **UPnP** — normally absent. If `upnp_probe` answers on a hotspot, it is not
  the phone; it is a misconfigured device behind it.

Capture what each probe returned and record it as evidence. "The gateway is the
phone, model inferred from `_airplay` TXT" is a complete finding.

## Decision tree

```
Is net:hotspot in the facts?
├── yes
│    ├── do NOT run router templates. Ever.
│    ├── identify the phone via DHCP/DNS/mDNS/HTTP -> device:model (soft)
│    ├── enumerate clients: ARP table, mDNS browse, SSDP
│    └── per-client runbooks: windows, macos, printer, camera, nas
└── no -> this is a normal LAN. Use attack-router / attack-wifi-clients.
```

## The clients are the network

A hotspot exists to connect devices to the phone's uplink. The interesting
targets are the laptop, the tablet, the camera and the printer on it — and they
are all reachable from the attack host because the phone bridges them.

```
ip neigh                        # every client the host has talked to or heard
arp -an                         # same, with the MAC for OUI lookup
avahi-browse -art               # mDNS services and the names/brands behind them
nmap -sn 172.20.10.0/28         # ping sweep, only if the operator allows it
```

Then classify each client by MAC OUI and advertised service, and hand it to the
per-class runbook: `attack-windows`, `attack-macos`, `attack-printer`,
`attack-camera`, `attack-nas`, `attack-iot`.

## Success facts

`net:hotspot`, `net:mobile`, a soft `device:model` for the phone, `host:live`
and `service:advertised` for the clients. **The honest report says the gateway
is the phone and no admin access exists** — not that the router runbook failed.

## What to do with the client list

Every client on a hotspot is a candidate. Rank by what the device holds:

1. **macOS or Windows laptop** — credentials, SSH keys, browser sessions.
2. **NAS or printer** — shares, stored documents, address books.
3. **Camera** — streams and default credentials.
4. **Phone or tablet** — out of scope by default; a stranger's device is not a
   target.

Record each client on its own asset node, then open the matching runbook. The
report reads: "hotspot gateway is an iPhone (model from `_airplay` TXT); three
clients enumerated; client X is a Windows host with SMB signing off." That is
more useful than any router finding could be, and it is honest about the phone.

## Rules

- **Never run router templates against a hotspot.** `soho-router-access`,
  `appliance-web` and `upnp-audit` produce noise, cost iterations and cannot
  succeed. This is the whole point of the class.
- Do not attempt to "get into" the phone. iOS and Android are not the target
  and the runbooks are not there.
- Do not try to bypass the carrier tethering plan, change APN or abuse the
  hotspot subscription.
- Never deauthenticate or isolate clients from the hotspot.
- No traffic interception, no MITM without explicit operator approval.
- No persistence, and no changes to the phone's configuration (you cannot, and
  should not try).

## Workflows

- `identify-gateway` — prove the gateway is a phone
- `map-clients` — enumerate and classify the devices on the hotspot
