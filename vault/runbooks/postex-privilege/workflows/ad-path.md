# Workflow — AD path

1. `ad_enum(domain, dc, username, password, mode="bloodhound")`.
2. Read the collection summary; note escalation paths, do not exploit them yet.
3. `ad_enum(mode="adcs")` if certificate services are present.
4. Record candidate paths as findings with the evidence that supports each.
