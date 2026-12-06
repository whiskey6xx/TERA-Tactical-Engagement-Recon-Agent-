# Workflow — one spray pass

1. Valid usernames only. Guessing usernames locks out real users for nothing.
2. Choose one password: `Password1`, `Summer2024`, `<vendor>123`.
3. Pace it: at most one attempt per account, with a delay between accounts.
4. Any hit is a credential: `validate_access` it, record it, and stop spraying.
5. If a second pass is needed, wait out the lockout window (default 30 min).
