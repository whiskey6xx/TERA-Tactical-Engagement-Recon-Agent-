# Workflow - exposed management panels

1. `http_probe("http://TARGET:8080/")` etc. for each non-standard web port.
2. Try the API root: `/api/json` (Jenkins), `/api/v1/namespaces` (K8s),
   `/_cat/indices` (Elasticsearch), `/api/health` (Grafana).
3. A JSON response with no login redirect is an unauthenticated panel.
4. Record the exact URL and what it disclosed.
