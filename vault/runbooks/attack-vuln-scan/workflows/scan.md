# Workflow — scan

1. `vuln_scan(target)` with the default tag set.
2. Each finding is recorded with severity and matched URL.
3. Pick the highest-severity finding that fits the tech stack.
4. Do not re-scan the same target with different severities to fish for results.
