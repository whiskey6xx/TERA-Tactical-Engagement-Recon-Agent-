# Tools

Generated from `terranova/tools.py` (45 tools). Refresh with
`./venv/bin/python scripts/doc-tools.py`.

| tool | what it does | offered in |
|---|---|---|
| `ad_enum` | Active Directory enumeration: BloodHound collection and ADCS misconfiguration  | post-ex |
| `asset_upsert` | Record something true about the world in the asset tree | attack, plan, post-ex, recon, report |
| `browse` | Render a web app in a real headless browser (Chromium) | attack, recon |
| `content_discovery` | Brute-force paths on a web server with ffuf to find hidden admin pages, backup | attack, recon |
| `cred_test` | Try a small, capped list of credentials against ONE service (ssh/ftp/telnet) | attack, post-ex |
| `cve_lookup` | Look up CVEs for a product and version (NVD 2 | attack |
| `engage` | Run a whole attack plan against one target | attack |
| `exploit_run` | Run a Metasploit exploit module against a host | attack |
| `exploit_search` | Search the local Exploit-DB mirror (searchsploit) for a product, version or CV | attack, post-ex |
| `explore_record` | Record an attempt in the exploration tree: what you hypothesised and how it tu | attack, plan, post-ex, recon, report |
| `hash_crack` | Crack a captured hash with hashcat against a wordlist (CPU) | post-ex |
| `http_probe` | Fetch a URL and return status, headers, title and a body snippet | attack, plan, recon |
| `job_cancel` | Stop a background job started with run_script | attack, post-ex, recon, report |
| `job_status` | Status and last lines of a background job started with run_script | attack, post-ex, recon, report |
| `local_context` | Read local addressing before scanning anything: interfaces, subnet, default ga | recon |
| `mdns_discover` | Ask mDNS/Bonjour what a host advertises | recon |
| `net_scan` | Run an nmap scan and get a compact summary | plan, recon |
| `privesc_scan` | Enumerate a Linux host you already have SSH access to, looking for local privi | post-ex |
| `remote_exec` | Run ONE command on a target over SSH using a credential you hold | attack, post-ex |
| `research_device` | Build a research dossier for the current target: default credentials, matching | attack, recon |
| `run_command` | Run one allowlisted recon command (nmap, curl, dig, nc, ssh, smbclient, ip, pi | recon, report |
| `run_script` | Write and start a full bash automation script in the workbench and keep workin | attack, post-ex, recon, report |
| `runbook_list` | List the runbooks that apply to what you are doing right now | always |
| `runbook_read` | Read one runbook, or just one of its flows | always |
| `service_probe` | Ask a specific non-HTTP service what it is: NFS exports, Redis, MongoDB, the D | attack |
| `skill_list` | List TERA's internal skills (how she operates: workflow, workspace, templates, | always |
| `skill_read` | Read one internal skill by name (see skill_list) | always |
| `smb_enum` | Enumerate SMB: signing, shares, users and sessions | post-ex, recon |
| `snmp_probe` | Query SNMP on network gear (switch, firewall, AP, router, printer) | post-ex, recon |
| `sqlmap_scan` | Test one URL parameter for SQL injection with sqlmap in batch mode (level/risk | attack |
| `upload_file` | Copy a local file (from the session scratch/ or payloads/) to a host over SFTP | post-ex |
| `upnp_probe` | Discover UPnP/SSDP on a host, read its device description, and list the router | recon |
| `validate_access` | Prove or disprove ONE credential against ONE in-scope host over a single vecto | attack, post-ex |
| `vault_read` | Read one vault note by its relative path, e | plan, post-ex, report |
| `vault_search` | Search the vault (asset tree, journal, knowledge base) for anything relevant | plan, report |
| `vault_write` | Create or overwrite a vault note | attack, plan, post-ex, recon, report |
| `vuln_scan` | Run nuclei against a web target to find known vulnerabilities, misconfiguratio | attack |
| `web_crack` | Try an ordered list of credentials against a web login form, one at a time, st | attack |
| `web_fetch` | Fetch one public page and return readable text | always |
| `web_login` | Attempt one browser login against a web portal and report whether it worked | attack |
| `web_research` | Search the public web for how a product or class of device is attacked | always |
| `web_scan` | Fingerprint a web server and run nikto for low-hanging web issues | recon |
| `web_search` | Search the public web for how a product, version or class of device is attacke | recon |
| `web_surface` | Map a web application before guessing paths: fetch the page and its JS/CSS bun | recon |
| `win_exec` | Run a command on a Windows host with a credential you hold, via SMB (netexec)  | post-ex |

## Blast radius

`cred_test`, `sqlmap_scan` and `ad_enum` (ADCS mode) are blast-radius high.
The tool refuses with a one-shot token (`/confirm <token>`), bound to that tool
and host, and expiring in five minutes. `--allow-high-blast` pre-authorises a
whole session, visibly.

## Execution backend

Every tool runs through `sandbox.run()`, which wraps the command as
`distrobox enter tera-kali -- <argv>`. `TERA_SANDBOX=host` forces host execution;
container-only tools then refuse rather than falling back silently.

## Phases

A run is driven by the plan frontier, and the phase caps the tool surface:

- **Recon** (20 tools) — done when every in-scope host has its open services enumerated
- **Plan** (7 tools) — done when each host has at least one ranked hypothesis worth testing
- **Attack** (22 tools) — done when every hypothesis carries a verdict: validated, failed or blocked
- **Post-Exploitation** (18 tools) — done when for each access gained, the privilege level and reach are recorded
- **Report** (9 tools) — done when the report is written and every finding has evidence
