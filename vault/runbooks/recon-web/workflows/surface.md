# Workflow — surface

1. `content_discovery(target, wordlist="common")` — one pass, not five.
2. For each interesting path (admin, login, api, backup), `http_probe` it.
3. `web_surface(target)` to list forms and parameters.
4. Recorda hypotheses as explore_record, one per interesting service.
