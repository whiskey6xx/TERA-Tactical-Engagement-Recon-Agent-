# Workflow — reuse

1. Pick the credential from the vault (verified=true).
2. Pick the next in-scope host exposing a matching service.
3. `validate_access(vector=..., username=..., password=...)`.
4. Record the verdict against that step. Do not generalise without a test.
