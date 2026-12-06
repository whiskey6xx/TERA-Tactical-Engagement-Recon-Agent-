---
type: reference
title: VLAN segmentation and the layer-2 attack surface
tags: [switching, vlan, segmentation, layer2, trunking, isolation]
---

# VLAN segmentation and the layer-2 attack surface

VLANs are the segmentation primitive of enterprise switching, and they are
almost always *claimed* rather than verified. A design document says `VOICE`,
`PCI` and `MGMT` are isolated; the running configuration on one access switch
says otherwise. Reading the switch is how you test the claim without sending a
single spoofed frame.

## The mechanics that matter

- An **access port** carries one VLAN, untagged. The VLAN it assigns to untagged
  frames is its **PVID** (`dot1qPvid`).
- A **trunk port** carries many VLANs, tagged with 802.1Q headers; one VLAN is
  the **native VLAN**, which travels untagged on that trunk.
- The switch keeps a **MAC table** per VLAN (BRIDGE-MIB for the default
  forwarding database, Q-BRIDGE-MIB `dot1qTpFdbTable` for per-VLAN entries) and
  an **ARP table** for IP-to-MAC resolution.
- A VLAN is a broadcast domain, not a security boundary by itself. Isolation
  becomes real at the router/firewall ACL between VLANs, or at a private-VLAN
  (PVLAN) mapping on the switch.

## What reading the switch tells you

| question | object | what a bad answer looks like |
|---|---|---|
| What VLANs exist and what are they called? | `dot1qVlanStaticName` | names like `MGMT`, `PCI`, `VOICE` confirm the design intent — and give the attacker the map |
| Which ports carry which VLANs? | `dot1qVlanStaticEgressPorts` | every port a member of every VLAN |
| What is each port's untagged VLAN? | `dot1qPvid` | `1` on every access port (default VLAN never changed) |
| What does the MAC table show per VLAN? | `dot1qTpFdbTable` | servers, printers and cameras in the user VLAN |
| Where is the management plane? | VLAN name + egress + ARP | management SVI reachable from a user VLAN |

Three findings come out of that table almost every time:

1. **A flat network with VLAN names.** VLANs exist in the configuration but the
   access ports all sit in one broadcast domain, or inter-VLAN routing permits
   everything. The names are decorative.
2. **Management reachable from user space.** The management VLAN has an SVI and
   an ACL that permits the user subnets "temporarily".
3. **Voice or AP ports that are effectively trunks.** A port labelled `PHONE`
   or `AP` that carries every VLAN is a layer-2 path from a desk to the core.

## The layer-2 attack surface, conceptually

These are the classic layer-2 weaknesses. They are described here so the design
risk can be recognised and reported; none of them is a technique we execute,
because each is disruptive and none is needed to prove the design is weak.

- **Switch spoofing / trunk negotiation.** A host that negotiates a trunk
  (DTP, or a switch port left in a dynamic mode) can receive multiple VLANs.
  Mitigation: disable DTP on access ports, set explicit `switchport mode access`,
  prune allowed VLAN lists on trunks.
- **Double tagging (VLAN hopping).** A frame with two 802.1Q tags crosses the
  first switch on its native VLAN, and the second switch forwards the inner tag.
  Unidirectional, and only from the native VLAN. Mitigation: a dedicated native
  VLAN that no access port uses, and no untagged access traffic on trunk ports.
- **CAM table flooding.** A flood of source MACs overflows the forwarding table
  and the switch falls back to flooding frames. Mitigation: port security,
  MAC limits per port.
- **ARP and DHCP spoofing.** A host answers ARP or DHCP for others. Mitigation:
  dynamic ARP inspection and DHCP snooping on access ports.
- **STP manipulation.** A host claims to be the root bridge and attracts
  traffic. Mitigation: BPDU guard and root guard on access ports.

The through-line: every one of these is a *port configuration* failure at the
edge. Reading the port configuration is enough to report it; actively exploiting
it changes the network's state, is not permitted by TERA's policy layer, and can
black-hole traffic for real users.

## Verifying segmentation without touching it

1. Walk `dot1qVlanStaticName` and `dot1qPvid` and record the mapping from port
   to VLAN to purpose.
2. Walk `dot1qVlanStaticEgressPorts` (or `dot1qVlanCurrentEgressPorts` for the
   dynamic view) and note any port in more VLANs than its role justifies.
3. Walk `dot1qTpFdbTable` per VLAN and summarise counts and sampled OUI
   vendors per VLAN. A "management" VLAN that contains printers and laptops is
   not a management VLAN.
4. Use the ARP table to attach IPs to those MACs, then compare with the asset
   register.
5. If the running config is available from a readable backup, check the actual
   port configuration: `switchport mode access`, `switchport access vlan`,
   `switchport trunk allowed vlan`, `switchport trunk native vlan`, `switchport
   nonegotiate`, port security. That is the evidence, not the diagram.

None of these steps injects a frame, negotiates a trunk, or changes a port.

## Reporting

A segmentation finding needs three things: the claim (from the design or the
VLAN naming), the observation (ports and VLANs from SNMP, or the config lines),
and the consequence (which systems become reachable from where). "All 48 access
ports are in VLAN 1 and the management SVI answers on VLAN 1" is a stronger
finding than "VLAN hopping may be possible", because it is observed, verifiable
and needs no exploit to be true.

## Sources

- IEEE 802.1Q (VLAN tagging, native VLAN, PVID) —
  https://standards.ieee.org/standard/802_1Q-2022.html
- RFC 4363, *Q-BRIDGE-MIB* (per-VLAN forwarding database, PVID,
  egress-port lists) — https://www.rfc-editor.org/rfc/rfc4363.html
- RFC 4188, *BRIDGE-MIB* — https://www.rfc-editor.org/rfc/rfc4188.html
- Cisco, *VLAN Security White Paper* (switch spoofing, double tagging,
  mitigations) —
  https://www.cisco.com/en/US/products/hw/switches/ps708/products_white_paper09186a008013159f.shtm
- Cisco, *PVLAN security response* (VLAN spoofing best practice) —
  https://www.cisco.com/warp/public/707/cisco-sr-20051220-pvlan.pdf
- Cisco Press, *Cisco LAN Switching* chapter material on double-tagging VLAN
  hopping and native-VLAN mitigation —
  https://ptgmedia.pearsoncmg.com/images/1587201534/samplechapter/1587201534content.pdf
- Wikipedia, *VLAN hopping* (switch spoofing vs double tagging, mitigations) —
  https://en.wikipedia.org/wiki/VLAN_hopping
