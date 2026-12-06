# NOTICE

TERA-NOVA is an authorized-testing tool. See [LEGAL.md](LEGAL.md) and the
warning in the README before running it against anything.

## Project license

Original TERA-NOVA code, templates, runbooks, skills and documentation are
licensed under the MIT License; see [LICENSE](LICENSE).

Portrait art in `art/` is AI-generated for this project and released under
CC0 1.0; see [art/LICENSE](art/LICENSE).

## Conceptual inspiration

The dual-graph design (asset graph plus exploration graph linked by anchors),
graph-change debounce, and the bounce of confirmed exploration facts into the
asset graph were informed by **ARTEX** (https://github.com/BaaRai/ARTEX,
upstream Autumn-27/ARTEX), which is AGPL-3.0. No ARTEX source files are vendored
here; TERA-NOVA is an independent Python implementation. If you fork and copy
ARTEX code, comply with AGPL-3.0 for that code.

The campaign architecture also draws on published work in autonomous
penetration testing and long-horizon agents; sources are cited in `docs/`.

## Dependencies

Python dependencies in `requirements.txt` (smolagents, litellm, requests,
PyYAML, rich, prompt_toolkit, playwright, impacket, paramiko, ldap3, pillow,
pyserial) remain under their own licenses. Kali tools executed in the optional
container are separate packages under their own licenses. Model weights are
not distributed with this repository and carry the license of their publisher.

## Security research

The `vault/kb` and `vault/runbooks` content is defensive/offensive security
reference material for authorized engagements. It includes vendor management
interfaces, default-credential policy and public CVE identifiers. Nothing here
grants permission to test a system you do not own or have written authorization
to test.
