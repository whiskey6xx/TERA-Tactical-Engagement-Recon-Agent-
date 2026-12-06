# Workflow — printer

1. `http_probe("http://<host>:631/")` and `:80` — many printers expose a web admin.
2. `net_scan(target, depth="services", ports="9100,631,515")` to confirm.
3. Port 9100 is PJL: `run_command("nmap -p 9100 --script pjl-ready-message <host>")`
   reads the display message. That proves you can reach the print channel.
4. Default printer credentials (admin/access, admin/admin, admin/1234) through the
   web UI. Record the verdict either way.
