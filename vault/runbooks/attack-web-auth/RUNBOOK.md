---
name: attack-web-auth
phase: attack
description: get past a login form without breaking it
requires: []
tools: [web_login, cred_test, browse]
noise: medium
blast_radius: low
---

# Attack — web authentication

A login form is a hypothesis: "default credentials work here". Test it once,
properly, then record the verdict.

## Decision tree

```
Do you have a username and password to try?
├── no  -> try defaults: admin/admin, admin/password, root/root
└── yes
    ├── it worked -> validate_access(web, ...) then record the credential
    ├── it failed once -> try ONE more pair, never a loop
    └── twice failed -> mark the hypothesis failed and move on
```

## Rules

- Two attempts per form. Lockout is real and it ends the engagement.
- Never spray a password list at a login form. That is `cred_test` on a
  protocol, not this.
- A verified login is a credential finding, with the URL as evidence.

## Workflows

- `login-form` — identify and submit the form
- `default-creds` — the short default list worth trying
