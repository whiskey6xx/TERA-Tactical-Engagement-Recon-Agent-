# Workflow — UPnP discovery

1. `upnp_probe(target)` — SSDP M-SEARCH, description fetch, identity.
2. Confirm `upnp:exposed`; record `device:model`, `device:serial`,
   `device:vendor`, `device:firmware`.
3. Read `SERVER`: it names the UPnP stack and version.
4. Capture the `serviceList` control URLs — those are the SOAP endpoints.
5. Stop. Nothing below this line changes the device.
