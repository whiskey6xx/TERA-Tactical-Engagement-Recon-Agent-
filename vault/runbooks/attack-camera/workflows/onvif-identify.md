# Workflow — ONVIF identification

1. `net_scan(target, depth="ports")` — 554, 80, 8080, 8000, 2020, 37777.
2. `run_command` a SOAP `GetDeviceInformation` POST to
   `http://TARGET/onvif/device_service` with `Content-Type: application/soap+xml`.
3. Read manufacturer, model, firmware and serial. Record `device:model`.
4. `GetProfiles` for stream URIs; `GetCapabilities` for PTZ/imaging.
5. Stop before any authenticated action. Identify, then hand to `access`.
