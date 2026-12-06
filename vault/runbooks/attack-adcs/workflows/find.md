# Workflow — enumerate AD CS

1. `ad_enum(domain, dc, username, password, mode="adcs")`.
2. Read the output for `ESC1`, `ESC2`, `ESC3`, `ESC8` and template names.
3. Record each vulnerable template as a finding with its ESC class.
4. Requesting a certificate is a separate, high-blast step. Ask before doing it.
