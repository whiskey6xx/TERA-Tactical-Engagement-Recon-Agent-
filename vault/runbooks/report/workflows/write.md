# Workflow — write the report

1. `vault_read` the asset tree findings and the engagement journal.
2. For each finding: host, evidence, impact, remediation.
3. Add the coverage section from the plan's blocked steps.
4. `vault_write("kb/findings.md", ...)` then finish.
