# Workflow — config backup exposure

A switch configuration backup is the highest-value file on the management
plane: SNMP communities (including RW), local usernames, enable secret hashes,
TACACS+/RADIUS keys, VLAN and ACL design, and often a management IP plan.
Finding one readable is a disclosure finding on its own.

1. `content_discovery("https://TARGET/", wordlist="common")` — the curated list
   already includes backup-style names; note any 200 with a non-HTML body.
2. Known names, GET only:
   `/backup`, `/backup.cfg`, `/config`, `/running-config`, `/startup-config`,
   `/nvram`, `/config.bak`, `/cfg/startup-config`. A 401/403 is "protected",
   a 200 with a text body is "exposed".
3. Read the UI source or JS bundles for backup transport: `tftp`, `scp`,
   `sftp`, `backup`, `export`, `restore`. A UI that offers "backup to TFTP"
   tells you the device will send its config to an address you control — that is
   a write path against the device's state and needs operator approval; it is
   not part of a read-only pass.
4. If a config is readable, extract and report categories, not secrets:
   SNMP community names, local account names (not hashes), AAA server
   addresses, VLAN/ACL names. Hashes are evidence; cracking belongs to
   post-exploitation with the operator's agreement.
5. Record the finding with the exact URL, the HTTP status, the content type and
   the size. A file that starts with `version 15.2` or `!Command: show running`
   is a configuration, and that verbatim line is the evidence.
6. Do not upload, restore, apply or overwrite a configuration. Do not use a
   backup endpoint to change the device; that is a destructive action.

Related: a readable config is how SNMP write access is *confirmed* rather than
tested — look for `snmp-server community <name> RW` instead of sending a `set`.
