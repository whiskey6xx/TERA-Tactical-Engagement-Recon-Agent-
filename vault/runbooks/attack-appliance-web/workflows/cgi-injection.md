# Workflow - CGI command injection

1. Find CGI endpoints: `content_discovery(wordlist="common")`, then the JS.
2. Identify parameters from `web_surface`.
3. Test a benign marker: `;id`, `|id`, `$(id)`.
4. Look for `uid=` in the response. That is execution.
5. Record it as a finding with the exact request as evidence.
