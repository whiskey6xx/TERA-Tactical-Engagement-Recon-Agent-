# Workflow — escalate to root

You have SSH access. Root is a separate finding.

1. `privesc_scan(host)` — one pass: sudo rules, SUID, caps, groups, cron,
   kernel. Read-only, uploads nothing.
2. Read its findings. A passwordless sudo rule is root immediately.
3. `remote_exec(host, "sudo -l")` to confirm the rule by hand before claiming it.
4. SUID/capabilities: compare against the distro default before believing one is
   exploitable. A SUID `find` is a shell; a SUID `passwd` is not.
5. If a checker or binary is genuinely needed, `upload_file` puts it in /tmp and
   `remote_exec` runs it. Uploads need approval.
5. Anything that writes (adding a user, editing sudoers) is refused, and that is
   correct: proving root is the job, keeping it is not.

Read-only steps run freely. Anything else needs the operator's `/confirm`.
