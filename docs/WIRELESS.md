# Wireless: a second radio, MAC rotation, and isolated networks

The Deck's built-in radio is the operator's link. A USB adapter is the *attack*
link: its own MAC, its own DHCP lease, and it can be rotated or put in monitor
mode without dropping the connection that keeps the session alive.

## What is supported

| adapter | driver | modes |
|---|---|---|
| MediaTek MT7921AU (FENVI AX1800, `0e8d:7961`) | `mt7921u` (in-kernel) | managed, AP, monitor |

The driver and firmware are in the kernel this Deck runs, so the adapter comes up
as soon as it is plugged in. `iw dev` lists it, `iw phy <phy> info` shows which
modes it allows.

## Making it the attack link

The container shares the host's network namespace, so "the container's NIC" is a
routing question, not a container one. The pattern, which
`vault/templates/wireless/wireless-link-setup.yaml` performs for any spare radio:

```
# clone the working Wi-Fi profile onto the adapter, as its own connection
nmcli connection clone Ardvark Ardvark-USB
nmcli connection modify Ardvark-USB connection.interface-name wlp4s0f3u1 \
    802-11-wireless.mac-address "" 802-11-wireless.bssid ""
nmcli connection modify Ardvark-USB ipv4.route-metric 50 ipv4.never-default yes
nmcli connection up Ardvark-USB
```

What that buys:

- the adapter is a **separate client** (its own MAC and lease),
- the **local subnet prefers it** (`route-metric 50` beats the built-in radio's
  `600`), so scans and the container's traffic leave by the adapter,
- the **default route stays on the built-in radio** (`never-default`), so the
  operator's internet and the agent's downloads are untouched.

Verify with `ip route get <gateway>` - it should name the adapter - and from the
container: `podman exec tera-kali ip route get <gateway>`.

## MAC rotation

Rotating a MAC is for one thing: getting past a **MAC blocklist**. It is done
through NetworkManager (`cloned-mac-address`), because a raw `ip link set` would
be undone on the next reconnect, and every rotation is logged in
`vault/sessions/_system/mac.json`.

- `/mac` - show the radios, their MACs, their connections and recent rotations
- `/mac rotate [iface]` - new locally administered address on the attack radio
- `/mac restore [iface]` - back to the hardware address
- `/mac auto on|off` - whether the workflow may rotate when a sweep is isolated

Locally administered addresses only (`02:...`): a scan needs "some client", not
a fake vendor identity.

**A new MAC does not defeat client isolation.** If the SSID itself isolates
clients, or the router blocks all clients from its own management plane, a new
address changes nothing. The run tries one rotation, says so, and moves on to the
reachability probes instead of rotating in a loop. On the network this was
developed against, rotation gave a new MAC and a new lease and the router still
refused every port - the block was at the SSID/AP level, not by MAC.

## Isolated networks: the workaround ladder

When a network sweep comes back "every address refuses, nothing exposes a
service", the workflow records the fact `net:isolated` and runs one workaround
template per pass, in this order, at most once each:

| template | what it tries |
|---|---|
| `wireless-mac-rotate` | fresh MAC on the attack radio, then rescan |
| `router-reach-probe` | every TCP port on the gateway, IPv6 link-local, DNS, SSDP - alternate doors |
| `wireless-link-setup` | bring a spare radio up as a second client |
| `wireless-monitor-capture` | passive 802.11 capture at layer 2 (needs root) |

If all of them fail the run ends with the isolation reason instead of inventing
hosts or burning iterations.

The knowledge lives in the templates; the workflow only decides *that* one should
run. Add a new workaround by writing a template with `requires: [net:isolated]`.

## The 5Ghost / BW16 board, without the Flipper

The 5Ghost is a Realtek RTL8720DN (BW16) board behind a **CH340 USB-UART** on
its USB-C. The Flipper app is only a serial console: the protocol is plain text
at **115200**, recovered from the open-source app
([pingequalab/5ghost-wifi-lab](https://github.com/pingequalab/5ghost-wifi-lab),
`fap/ghost5.c`). So the Flipper is not needed - plug the board's USB-C into the
Deck and drive the UART directly.

```
HELLO                          firmware + capabilities
LISTAP                         scan 2.4 and 5 GHz -> AP: lines, then SCAN:OK
CAPTURE <bssid> <channel>      handshake capture -> HSFRAME:/HSBEACON: hex frames
CAPSTOP                        stop the capture
PMKID <bssid> <channel>        clientless PMKID attempt
CHANNEL <n>                    park the radio
DEAUTHADD <bssid> <client> <ch> / DEAUTHRUN     (high blast, operator gated)
STOP                           stop whatever is running
```

`AP:idx|ssid|bssid|ch|security|rssi|pmf` - an empty SSID means a hidden AP.

Tera's driver is `terranova/board.py`. It assembles the captured hex frames
into a **PCAP** itself (linktype 105, plain 802.11 - what `aircrack-ng` reads),
so no Flipper proxy is involved:

```
./venv/bin/python scripts/board_probe.py --scan          # HELLO + AP list
./venv/bin/python -m terranova.board capture \
    --bssid AA:BB:CC:DD:EE:FF --channel 149 --out vault/sessions/00001/notes/hs.pcap
```

Two practical notes:

- Captures are session artifacts: write them under the session workspace
  (`vault/sessions/<id>/notes/`), not a global scratch folder.
- The container does not see `/dev/ttyUSB0`; run board commands on the **host**
  (template steps use `host: true`).
- The CH340 comes up `root:dialout 660`. A udev rule with `TAG+="uaccess"` gives
  the operator access (see the rule below); until then the port cannot be opened.

Cracking the captured handshake still needs `aircrack-ng`, which is not
installed: `sudo dnf install aircrack-ng`.

## Monitor mode (operator step, needs root)

The agent runs as the operator's user and cannot `sudo`. The monitor template
uses `sudo -n`, so it fails fast with a clear message instead of hanging on a
prompt. To do it yourself:

```
sudo ip link set wlp4s0f3u1 down
sudo iw dev wlp4s0f3u1 set type monitor
sudo ip link set wlp4s0f3u1 up
sudo iw dev wlp4s0f3u1 set channel 1
sudo tcpdump -i wlp4s0f3u1 -nn -w vault/sessions/00001/notes/wireless.pcap "type mgt"
```

A capture is only useful with a client joining while you listen (that is where
the WPA handshake is). Cracking it needs `aircrack-ng`, which is **not installed**
on this host or in `tera-kali`; install it first:

```
sudo dnf install aircrack-ng
```

Passive capture only: no deauthentication, no injection. Forcing clients off an
AP is a different blast class and is not part of this template.

## Why the steps run on the host

`host: true` in a template step runs it with the host's own shell instead of
inside `tera-kali`. Radios belong to the host: NetworkManager owns them, and the
container shares the network namespace but not the privileges, so `nmcli` link
changes and `iw` only work host-side. Everything else - nmap, curl, the tools -
still runs in the container.
