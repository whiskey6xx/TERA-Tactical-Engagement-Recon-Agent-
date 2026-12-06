# Workflow — classify and hand off

1. For each client, read the OUI vendor and the advertised services.
2. Assign a class: windows, macos, linux, printer, camera, nas, iot, phone.
3. For the highest-value non-phone client, open its runbook and follow its
   identify workflow. One client at a time.
4. Record facts per client on its asset node: `device:*`, `service:*`, `web:ui`.
5. Skip phones and unknown personal devices. Report them as out of scope.
6. Stop when the asset tree covers the clients; there is no need to touch every
   one of them to prove the pattern.
