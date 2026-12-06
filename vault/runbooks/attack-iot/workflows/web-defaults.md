# Workflow — IoT web defaults

1. `web_crack(target, max_attempts=3)` — documented vendor defaults only.
2. On success: `validate_access(vector="web", ...)`, record `access:admin`.
3. Read: device config, network settings, cloud account, firmware version,
   update URL. Do not change any of them.
4. Firmware image readable without auth? Download it, hash it, and hand it to
   analysis — never flash it.
5. Stop. No reboot, no reset, no provisioning changes.
