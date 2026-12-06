# Workflow — NAS admin panel

1. `http_probe` on 80/443/5000/5001/8080 — the title names the vendor.
2. `content_discovery` for the login endpoint if the root redirects.
3. `web_crack(target, max_attempts=3)` — vendor defaults only.
4. On success: `validate_access(vector="web", ...)`, record `access:admin`.
5. Read: shared folders and their ACLs, backup repositories, cloud sync
   accounts, scheduled task list. Each is a finding.
6. Do not touch, create, run or delete anything in the panel.
