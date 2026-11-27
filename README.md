# Scanopy skill for Pi and Claude Code

An unofficial Agent Skill and standalone Python CLI for the [Scanopy](https://scanopy.net/) API. It uses only the Python standard library. Read support for Scanopy Community 0.17.8 and 0.20.1 (API v1).

## Install

1. Install Python 3.10 or newer. For [Pi](https://pi.dev/), clone or copy this repository to `~/.pi/agent/skills/scanopy/` and run `/reload`. For [Claude Code](https://code.claude.com/), use `~/.claude/skills/scanopy/` and invoke `/scanopy`. For standalone use, run the commands below from the checkout.
2. Copy `config.example.json` to `~/.config/scanopy/config.json`. Set `url` to your Scanopy server's final HTTPS URL. If your deployment uses a private CA, set `ca_file` to the local PEM CA file. Do not disable TLS verification.
3. Create a dedicated **User API Key** in Scanopy. Grant **Viewer** access only to the networks you need. Store the key in `~/.config/scanopy/api-token` with mode `0600`, or set `SCANOPY_API_TOKEN` securely in your environment. Do not put the key in the repository, chat, or shell history.
4. Run `python3 scripts/scanopy.py version` and `python3 scripts/scanopy.py sites`. The first command checks connectivity; the second checks API access.

Claude Code 2.1.332 was smoke-tested with `/scanopy` without API access. The CLI was tested separately against Scanopy from a terminal.

## Examples

```sh
python3 scripts/scanopy.py hosts --search access-switch
python3 scripts/scanopy.py switch-ports access-switch --active-only
python3 scripts/scanopy.py switch-ports access-switch --json
python3 scripts/scanopy.py aps --json
```

`switch-ports` reports the last inventory snapshot known to Scanopy for each interface. It shows the last-seen time, link state, native VLAN, LLDP or CDP neighbor (when available), and learned MACs with any matching inventory names or IPs. It does not contact the switch, trigger a scan, or infer cabling from MACs. Devices behind a bridge or AP can appear on its port. Verify on the switch if you need live port assignments. JSON includes complete MAC lists and marks the report as `live: false`.

Tested with SONiC and UniFi switches. On Scanopy 0.20+, neighbor evidence and resolved references come from the per-interface neighbours endpoint and appear in JSON as `neighbor_details`. Older snapshots may return empty neighbor lists after an upgrade. Available fields depend on what Scanopy collected. A UniFi switch can report link state and neighbors without reporting native VLANs or learned MACs. Missing fields are not evidence that nothing is attached.

Commands that change inventory require `--apply`. The built-in tag and service-order writes are disabled on Scanopy 0.20+ until their payloads are verified; use the Scanopy UI instead. See [SKILL.md](SKILL.md) for the approval workflow and [references/api.md](references/api.md) for API details.

## Tests

```sh
python3 -m unittest discover -s tests
```

The tests use synthetic inventory and do not require a Scanopy instance or API key.
