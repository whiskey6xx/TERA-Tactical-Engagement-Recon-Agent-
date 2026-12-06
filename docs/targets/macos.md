# Target class: macOS endpoints

MacBooks, iMacs, Mac minis — personal machines and small-office hosts.

## How it identifies itself

Bonjour does the work. `mdns_discover` asks, and the Mac answers.

| record | meaning |
|---|---|
| `_ssh._tcp` | Remote Login, port 22 |
| `_rfb._tcp` | Screen Sharing, port 5900 |
| `_afpovertcp._tcp` | AFP, port 548 — **macOS only, this is conclusive** |
| `_device-info._tcp` | TXT record `model=MacBookPro18,3` — exact hardware |
| `_airplay._tcp` | Apple media services |

## Tools

| tool | use |
|---|---|
| `mdns_discover` | identify the Mac and its services without scanning |
| `net_scan` | confirm 22 / 5900 / 445 / 548 / 3283 |
| `cred_test` | one SSH credential attempt |
| `privesc_scan(platform="macos")` | seven read-only checks over SSH |
| `remote_exec` | read configs, list keys |

## Templates

Templates live in `vault/templates/` (seeded from the package on first run); the ids below are entries in that library.

| template | stage | what it does |
|---|---|---|
| `macos-identify` | identify | Bonjour model/service discovery, then the macOS fingerprint |
| `soho-macos-access` | access | SSH credential path and read-only local enumeration |
| `soho-credential-sweep` | escalate | reuse a held credential across in-scope hosts |

Picked automatically when the target classifies as `macos` (Bonjour / AFP in its
signature). The runbook is `attack-macos`.


## Short names

The account name is predictable: `firstname`, `flastname`, `firstlast`. The
Bonjour hostname (`macbook-pro`) suggests a personal machine with one user.

## Post-ex

`sudo -n -l` shows NOPASSWD rules without a prompt. `~/.ssh` keys unlock *other*
hosts. World-writable `/Library/LaunchDaemons` entries run as root at boot.

## Boundaries

- The keychain is listed, never dumped.
- No persistence, no TCC bypass tooling, no installing anything.
- Personal files are out of scope; access is the objective, not data.

## How an iteration reaches this class

The workflow classifies the target from facts, reads the matching runbook
(`attack-macos`), then picks the generic template whose signature matches — for
this class: `macos-identify`, `soho-macos-access`, `soho-credential-sweep`. It
renders that into a full bash script for this session, runs it as a background
job in the Kali container and checks it with timed `job_status` calls. If the
script fails, the session's `tasks/` records what was tried, so the next pass
refines the script or picks the next fitting template instead of repeating the
same reconnaissance.

Facts that would unlock another template for this class: SSH (`service:ssh`) or
Screen Sharing (`port:5900`), which make the local-enumeration steps worthwhile.
