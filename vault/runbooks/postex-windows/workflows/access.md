# Workflow — establish access

1. `win_exec(target, "whoami /priv")`.
2. `win_exec(target, "whoami /groups")` — domain admin shows here.
3. If `Pwn3d!` appears, the host is administered. Record it.
4. Do not run the same command twice; the result will not change.
