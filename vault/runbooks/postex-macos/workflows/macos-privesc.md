# Workflow - macOS privilege escalation

1. `privesc_scan(target, platform="macos")`.
2. `NOPASSWD` in sudo output is the fastest path - read exactly what it allows.
3. World-writable entries in `/Library/LaunchDaemons` run as root at boot.
4. `~/.ssh` keys are credentials for other hosts; record them, do not use blindly.
