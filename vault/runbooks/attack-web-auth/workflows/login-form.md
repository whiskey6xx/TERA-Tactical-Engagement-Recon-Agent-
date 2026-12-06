# Workflow — login form

1. `web_surface(target)` to find the form and its field names.
2. `web_login(target, username, password)` — it drives a real browser.
3. Success is judged from observable state, not from the model's opinion.
4. On success: `validate_access(vector="web", ...)` then record the credential.
