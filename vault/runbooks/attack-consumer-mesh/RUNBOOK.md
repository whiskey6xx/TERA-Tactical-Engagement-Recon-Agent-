---
name: attack-consumer-mesh
phase: attack
description: Mesh kit (Deco, Orbi, Velop, AmpliFi, Nest, eero) controller-versus-node decision tree
requires: [web:ui]
tools: [upnp_probe, mdns_discover, http_probe, web_surface, web_scan, web_crack, web_login]
noise: low
blast_radius: high
---

# Attack — consumer mesh kit

A mesh is a controller plus satellites. The controller holds the config; the
satellites mostly hold a backhaul relationship and a copy of the Wi-Fi config.
That means two rules before anything else:

1. **Find the controller.** Attacking a satellite is usually attacking a node
   with no admin account of its own.
2. **Decide local UI versus app-only.** Nest Wifi, eero and Starlink have no
   local login; Deco, Orbi, Velop and AmpliFi expose one (sometimes partially).

Do not join, re-key or reset a mesh. Re-keying the group breaks the owner's
backhaul; a reset orphans every satellite.

## Identify the family

| family | controller address | local UI | management model |
|---|---|---|---|
| TP-Link Deco | `tplinkdeco.net`, gateway IP | yes (limited) | app-first, local password set at setup |
| Netgear Orbi | `orbilogin.com`, `192.168.1.1` | yes | local admin (`admin` / `password` out of box) + Orbi app |
| Linksys Velop | `192.168.1.1`, `linksyssmartwifi.com` | yes | Linksys cloud account; new nodes force creating a password |
| Ubiquiti AmpliFi | `192.168.124.1` | limited | AmpliFi app |
| Google Nest Wifi / Google Wifi | `192.168.86.1` | **no** | Google Home app / Google account |
| eero (Amazon) | gateway IP | **no** | eero app / eero account |
| Starlink router | `192.168.1.1` | **no** | Starlink app / account |

Signals: mDNS (`_googlecast`, `_googlezone`), SSDP description, page title
(`Deco`, `Orbi`, `Velop`, `AmpliFi`), a redirect to an app store, or a status
stub that only reports uptime.

## Decision tree

```
Can you reach a login form on the controller?
├── no
│   ├── title/redirect names Google, eero or Starlink
│   │     -> app-managed: record mesh:controller and STOP local auth testing
│   └── nothing but a status page
│         -> read-only local API; record it, do not fuzz it
└── yes
    ├── factory-state credential? (Orbi admin/password, UniFi ubnt/ubnt)
    │     -> one explicit attempt, then stop
    ├── setup forces "create password"? -> no default; stop
    └── login exists and policy unknown
          -> web_crack max_attempts 3, then stop on lock
```

## Credential policy

- **Deco:** no default admin password; it is created during app setup. The label
  carries the SSID, not an admin secret
  ([TP-Link Deco FAQ](https://www.tp-link.com/us/support/faq/2641/)).
- **Orbi:** `admin` / `password` from the factory, with the username fixed and
  the setup flow pushing a change
  ([Netgear community](https://community.netgear.com/t5/Orbi-WIFI-6-AX-AND-Wi-Fi-6E/RBR750/m-p/2315215/highlight/true)).
- **Velop:** older firmware `admin/admin`; newer mesh nodes require creating an
  admin password before first access
  ([Linksys 1626](https://support.linksys.com/kb/article/1626-it/)).
- **AmpliFi:** app-managed; the local page is informational. Do not assume a
  useful admin default.
- **Nest Wifi / eero / Starlink:** no local credential exists
  ([Starlink support](https://starlink.com/bt/support/article/f9a1d602-9204-e70c-a780-f2619d99f9c7),
  [eero support](https://support.eero.com/hc/es-mx/articles/207852793--Qu%c3%a9-dispositivos-m%c3%b3viles-puedo-utilizar-para-configurar-y-gestionar-mis-eeros)).

There is no serial-as-password pattern in this family. Do not invent one.

## Mesh-specific risks

- **Mesh group key (adjacency, not remote):** TP-Link Deco XE75/XE5300/WE10800
  shipped a hard-coded RSA-512 mesh group private key. An attacker within radio
  range could impersonate a node. This is not reachable from the LAN
  ([CVE-2026-15469](https://www.tp-link.com/us/support/faq/5263/)).
- **Guest network isolation:** the guest SSID is often the only unauthenticated
  way onto the LAN, and the mesh may not isolate it the way the marketing says.
  Test client-to-client reachability, not just internet access.
- **Satellite management:** many satellites accept the controller's config over
  an unauthenticated backhaul protocol. That is a design property, not a bug to
  exploit; record it and move on.
- **UPnP:** mapped on the controller if at all. Read mappings, never write.
- **Cloud account:** the real credential for app-managed kits. Out of LAN scope
  unless account testing is explicitly in scope.

## Safe tests

1. `mdns_discover` the candidate controller; `upnp_probe` if SSDP answers.
2. `http_probe` the controller and each candidate node; compare titles.
3. `web_surface` only on a page that renders a real login form.
4. `web_crack` `max_attempts: 3` on a local form; stop at the first lock notice.
5. Record `mesh:controller` vs `mesh:node` and the family; a node that names the
   controller is enough to map the topology without touching anything.

## Hard no's

- Do not add a node, join the mesh, or push a mesh key.
- Do not factory-reset a node: it orphans the satellites and may need the app
  and the owner's account to recover.
- Do not change the backhaul band, channel or SSID.
- Do not flash firmware on a satellite.
- App-managed kits: do not attempt account guessing from the LAN.

## Success signals

- `mesh:controller` + `device:model` + `device:vendor`
- `credential:web` / `access:admin` on a local controller UI (read-only proof)
- documented `mesh:node` topology, guest-network reachability finding
- an app-only verdict is a valid result: it redirects effort to the ISP gateway

## Lockout behavior

Orbi/Deco/Velop throttle repeated failures; there is no lockout to trip on
app-managed kits because there is no local login. Cap local attempts at three and
never reset to clear a lock.

## Related library entries

- templates: `consumer-mesh-controller-surface`, `consumer-router-fingerprint`,
  `consumer-router-auth-surface`
- note: `kb/consumer-routers/mesh-app-managed.md`

## Sources

- [TP-Link — Deco web management page](https://www.tp-link.com/us/support/faq/2641/)
- [TP-Link — Deco CVE-2026-15469 advisory](https://www.tp-link.com/us/support/faq/5263/)
- [Netgear community — Orbi credentials](https://community.netgear.com/t5/Orbi-WIFI-6-AX-AND-Wi-Fi-6E/RBR750/m-p/2315215/highlight/true)
- [Linksys — mesh node admin password](https://support.linksys.com/kb/article/1626-it/)
- [Starlink — no administrator portal](https://starlink.com/bt/support/article/f9a1d602-9204-e70c-a780-f2619d99f9c7)
- [eero — app-only management](https://support.eero.com/hc/es-mx/articles/207852793--Qu%c3%a9-dispositivos-m%c3%b3viles-puedo-utilizar-para-configurar-y-gestionar-mis-eeros)
