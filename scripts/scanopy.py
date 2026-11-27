#!/usr/bin/env python3
"""Small, dependency-free CLI for the Scanopy v1 API.

Authenticated requests require HTTPS or a loopback URL by default. Store the
user API key in SCANOPY_API_TOKEN/SCANOPY_API_KEY or a mode-0600 token file.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import ssl
import stat
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Any

DEFAULT_URL = "http://127.0.0.1:16072"
DEFAULT_CONFIG_FILE = "~/.config/scanopy/config.json"
DEFAULT_TOKEN_FILE = "~/.config/scanopy/api-token"
COLORS = (
    "Pink", "Rose", "Red", "Amber", "Orange", "Green", "Emerald", "Teal",
    "Cyan", "Blue", "Indigo", "Purple", "Fuchsia", "Violet", "Sky", "Gray",
    "Lime", "Yellow",
)
ZERO_UUID = "00000000-0000-0000-0000-000000000000"
EPOCH = "1970-01-01T00:00:00Z"


class ScanopyError(RuntimeError):
    pass


def eprint(*args: object) -> None:
    print(*args, file=sys.stderr)


def is_loopback(host: str | None) -> bool:
    return host in {"127.0.0.1", "localhost", "::1"}


def check_transport(url: str) -> None:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme == "https" or (parsed.scheme == "http" and is_loopback(parsed.hostname)):
        return
    if os.environ.get("SCANOPY_ALLOW_INSECURE_HTTP") == "1":
        eprint("WARNING: sending a bearer token over insecure HTTP")
        return
    raise ScanopyError(
        "Refusing to send an API key over non-loopback HTTP. Use HTTPS, the "
        "documented SSH tunnel, or explicitly set SCANOPY_ALLOW_INSECURE_HTTP=1."
    )


def load_config(config_file: str) -> dict[str, Any]:
    path = Path(config_file).expanduser()
    if not path.exists():
        return {}
    if not path.is_file():
        raise ScanopyError(f"Config path is not a regular file: {path}")
    try:
        config = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ScanopyError(f"Cannot read Scanopy config {path}: {exc}") from None
    if not isinstance(config, dict):
        raise ScanopyError(f"Scanopy config must contain a JSON object: {path}")
    allowed = {"url", "token_file", "ca_file"}
    unknown = sorted(set(config) - allowed)
    if unknown:
        raise ScanopyError(f"Unknown Scanopy config field(s): {', '.join(unknown)}")
    return config


def load_token(token_file: str) -> str:
    token = os.environ.get("SCANOPY_API_TOKEN") or os.environ.get("SCANOPY_API_KEY")
    if token:
        return token.strip()

    path = Path(token_file).expanduser()
    if not path.exists():
        raise ScanopyError(
            "No user API key found. Set SCANOPY_API_TOKEN or create "
            f"{path} with mode 0600."
        )
    info = path.stat()
    if not stat.S_ISREG(info.st_mode):
        raise ScanopyError(f"Token path is not a regular file: {path}")
    if info.st_uid != os.getuid():
        raise ScanopyError(f"Token file is not owned by the current user: {path}")
    if info.st_mode & 0o077:
        raise ScanopyError(f"Token file permissions are too broad; run: chmod 600 {path}")
    token = path.read_text(encoding="utf-8").strip()
    if not token:
        raise ScanopyError(f"Token file is empty: {path}")
    return token


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # urllib can forward Authorization on a redirect, even to another origin.
        return None


class Client:
    def __init__(self, base_url: str, token_file: str, ca_file: str | None = None):
        self.base_url = base_url.rstrip("/")
        self.token_file = token_file
        self.ca_file = ca_file
        self._token: str | None = None
        self._uses_sites: bool | None = None

    def uses_sites(self) -> bool:
        if self._uses_sites is None:
            info = self.data("GET", "/api/version", authenticated=False) or {}
            match = re.match(r"^v?(\d+)\.(\d+)\.(\d+)", str(info.get("server_version", "")))
            if not match:
                raise ScanopyError("Could not identify the Scanopy server version")
            self._uses_sites = tuple(map(int, match.groups())) >= (0, 20, 0)
        return self._uses_sites

    def request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        data: Any | None = None,
        authenticated: bool = True,
    ) -> Any:
        if not path.startswith("/"):
            path = "/" + path
        url = self.base_url + path
        if params:
            def encode_query_value(value: Any) -> Any:
                if isinstance(value, bool):
                    return "true" if value else "false"
                if isinstance(value, (list, tuple)):
                    return [encode_query_value(item) for item in value]
                return value

            clean = {
                key: encode_query_value(value)
                for key, value in params.items()
                if value is not None
            }
            url += "?" + urllib.parse.urlencode(clean, doseq=True)

        headers = {"Accept": "application/json", "User-Agent": "pi-scanopy-skill/1"}
        if authenticated:
            check_transport(self.base_url)
            if self._token is None:
                self._token = load_token(self.token_file)
            headers["Authorization"] = f"Bearer {self._token}"

        body = None
        if data is not None:
            body = json.dumps(data).encode("utf-8")
            headers["Content-Type"] = "application/json"

        req = urllib.request.Request(url, data=body, headers=headers, method=method.upper())
        context = None
        if urllib.parse.urlparse(url).scheme == "https":
            if self.ca_file:
                ca_path = Path(self.ca_file).expanduser()
                if not ca_path.is_file():
                    raise ScanopyError(f"Configured CA file does not exist: {ca_path}")
                context = ssl.create_default_context(cafile=str(ca_path))
            else:
                context = ssl.create_default_context()
        try:
            opener = urllib.request.build_opener(NoRedirect(), urllib.request.HTTPSHandler(context=context))
            with opener.open(req, timeout=30) as response:
                raw = response.read()
        except urllib.error.HTTPError as exc:
            exc.close()
            hint = "; use the final Scanopy base URL (redirects are not followed)" if 300 <= exc.code < 400 else ""
            raise ScanopyError(f"Scanopy API returned HTTP {exc.code}{hint}") from None
        except urllib.error.URLError as exc:
            raise ScanopyError(f"Cannot reach Scanopy at {self.base_url}: {exc.reason}") from None
        except OSError as exc:
            raise ScanopyError(f"Cannot reach Scanopy at {self.base_url}: {exc}") from None

        if not raw:
            return None
        try:
            result = json.loads(raw.decode("utf-8"))
        except json.JSONDecodeError as exc:
            raise ScanopyError(f"Scanopy returned invalid JSON: {exc}") from None
        if isinstance(result, dict) and result.get("success") is False:
            raise ScanopyError("Scanopy API request failed")
        return result

    def data(self, method: str, path: str, **kwargs: Any) -> Any:
        result = self.request(method, path, **kwargs)
        if isinstance(result, dict) and "data" in result:
            return result["data"]
        return result


def render_table(rows: list[dict[str, Any]], columns: list[tuple[str, str]]) -> None:
    if not rows:
        print("No results.")
        return
    rendered: list[list[str]] = []
    for row in rows:
        rendered.append([str(row.get(key, "") if row.get(key) is not None else "") for key, _ in columns])
    widths = []
    for i, (_, title) in enumerate(columns):
        widths.append(min(60, max(len(title), *(len(r[i]) for r in rendered))))
    print("  ".join(title.ljust(widths[i]) for i, (_, title) in enumerate(columns)))
    print("  ".join("-" * width for width in widths))
    for row in rendered:
        values = [value if len(value) <= widths[i] else value[: widths[i] - 1] + "…" for i, value in enumerate(row)]
        print("  ".join(value.ljust(widths[i]) for i, value in enumerate(values)))


def output(data: Any, as_json: bool) -> None:
    if as_json:
        print(json.dumps(data, indent=2, ensure_ascii=False))
    else:
        print(data)


def scope_params(modern: bool, scope_id: str | None, *, singular: bool = False) -> dict[str, Any]:
    if not scope_id:
        return {}
    if not modern:
        return {"network_id": scope_id}
    return {"site_id": scope_id} if singular else {"site_ids": [scope_id]}


def list_networks(client: Client) -> list[dict[str, Any]]:
    path = "/api/v1/sites" if client.uses_sites() else "/api/v1/networks"
    return client.data("GET", path, params={"limit": 0}) or []


def require_legacy_write_schema(args: argparse.Namespace, client: Client) -> None:
    if args.apply and client.uses_sites():
        raise ScanopyError("This helper's write payload is not verified for the sites API; use the Scanopy UI")


def list_tags(client: Client) -> list[dict[str, Any]]:
    return client.data("GET", "/api/v1/tags", params={"limit": 0}) or []


def find_tag(client: Client, name: str) -> dict[str, Any] | None:
    tags = list_tags(client)
    exact = [tag for tag in tags if tag.get("name") == name]
    if exact:
        return exact[0]
    folded = [tag for tag in tags if str(tag.get("name", "")).casefold() == name.casefold()]
    return folded[0] if len(folded) == 1 else None


def organization_id(client: Client, network_id: str | None = None) -> str:
    networks = list_networks(client)
    if network_id:
        networks = [network for network in networks if network.get("id") == network_id]
        if not networks:
            raise ScanopyError(f"Network not found or inaccessible: {network_id}")
    org_ids = {network.get("organization_id") for network in networks if network.get("organization_id")}
    if len(org_ids) != 1:
        raise ScanopyError("Could not determine a unique organization ID from accessible networks")
    return str(next(iter(org_ids)))


def create_tag(
    client: Client,
    name: str,
    description: str | None,
    color: str,
    network_id: str | None,
) -> dict[str, Any]:
    payload = {
        "id": ZERO_UUID,
        "created_at": EPOCH,
        "updated_at": EPOCH,
        "name": name,
        "description": description,
        "color": color,
        "is_application": False,
        "organization_id": organization_id(client, network_id),
    }
    try:
        return client.data("POST", "/api/v1/tags", data=payload)
    except ScanopyError as exc:
        if "HTTP 403" in str(exc):
            raise ScanopyError(
                "Creating an organization-wide tag requires an Admin API key. "
                "Prefer creating the tag once in the Scanopy UI, then use a "
                "network-scoped Member key to assign it."
            ) from None
        raise


def get_unifi_aps(client: Client, network_id: str | None = None) -> list[dict[str, Any]]:
    modern = client.uses_sites()
    params = {"limit": 0, **scope_params(modern, network_id)}
    params.update({"service_definitions": ["Unifi Access Point"]} if modern else {"search": "Unifi Access Point"})
    services = client.data("GET", "/api/v1/services", params=params) or []
    services = [
        service for service in services
        if str(service.get("service_definition", "")).casefold() == "unifi access point"
    ]
    host_ids = sorted({str(service["host_id"]) for service in services if service.get("host_id")})
    if not host_ids:
        return []
    host_params = {"limit": 0, "ids": host_ids, "include_children": True,
                   **scope_params(modern, network_id)}
    hosts = client.data("GET", "/api/v1/hosts", params=host_params) or []
    return sorted(hosts, key=lambda host: str(host.get("name", "")).casefold())


def binding_input(binding: dict[str, Any]) -> dict[str, Any]:
    binding_type = binding.get("type")
    if binding_type == "IPAddress":
        return {
            "id": binding["id"],
            "type": "IPAddress",
            "ip_address_id": binding["ip_address_id"],
        }
    if binding_type == "Port":
        return {
            "id": binding["id"],
            "type": "Port",
            "port_id": binding["port_id"],
            "ip_address_id": binding.get("ip_address_id"),
        }
    raise ScanopyError(f"Unsupported service binding type: {binding_type}")


def reordered_service_payload(host: dict[str, Any]) -> tuple[list[dict[str, Any]], list[str], list[str]]:
    services = sorted(host.get("services") or [], key=lambda service: service.get("position", 0))
    unifi = [service for service in services if service.get("service_definition") == "Unifi Access Point"]
    if len(unifi) != 1:
        raise ScanopyError(
            f"Expected exactly one Unifi Access Point service on {host.get('name')}, found {len(unifi)}"
        )
    reordered = [unifi[0], *[service for service in services if service["id"] != unifi[0]["id"]]]
    inputs = []
    for position, service in enumerate(reordered):
        inputs.append(
            {
                "id": service["id"],
                "service_definition": service["service_definition"],
                "name": service["name"],
                "position": position,
                "tags": service.get("tags") or [],
                "virtualization": service.get("virtualization"),
                "bindings": [binding_input(binding) for binding in service.get("bindings") or []],
            }
        )
    before = [service.get("service_definition", "") for service in services]
    after = [service.get("service_definition", "") for service in reordered]
    return inputs, before, after


def host_reorder_request(host: dict[str, Any], services: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "id": host["id"],
        "name": host["name"],
        "hostname": host.get("hostname"),
        "description": host.get("description"),
        "hidden": host["hidden"],
        "tags": host.get("tags") or [],
        "virtualization": host.get("virtualization"),
        "expected_updated_at": host["updated_at"],
        "services": services,
    }


def verify_reordered_host(before: dict[str, Any], after: dict[str, Any]) -> None:
    for field in ("id", "name", "hostname", "description", "hidden", "tags", "virtualization"):
        if before.get(field) != after.get(field):
            raise ScanopyError(f"Post-update verification failed for {before.get('name')}: changed {field}")
    before_services = {service["id"]: service for service in before.get("services") or []}
    after_services = {service["id"]: service for service in after.get("services") or []}
    if set(before_services) != set(after_services):
        raise ScanopyError(f"Post-update verification failed for {before.get('name')}: service IDs changed")
    for service_id, old_service in before_services.items():
        new_service = after_services[service_id]
        for field in ("name", "service_definition", "tags", "virtualization"):
            if old_service.get(field) != new_service.get(field):
                raise ScanopyError(
                    f"Post-update verification failed for {before.get('name')}: service {field} changed"
                )
        old_bindings = {binding["id"] for binding in old_service.get("bindings") or []}
        new_bindings = {binding["id"] for binding in new_service.get("bindings") or []}
        if old_bindings != new_bindings:
            raise ScanopyError(f"Post-update verification failed for {before.get('name')}: bindings changed")
    ordered = sorted(after_services.values(), key=lambda service: service.get("position", 0))
    if not ordered or ordered[0].get("service_definition") != "Unifi Access Point":
        raise ScanopyError(f"Post-update verification failed for {before.get('name')}: UniFi is not first")


def host_summary(host: dict[str, Any]) -> dict[str, Any]:
    ips = host.get("ip_addresses") or []
    return {
        "id": host.get("id"),
        "name": host.get("display_name") or host.get("name") or host.get("hostname"),
        "hostname": host.get("hostname"),
        "ips": ", ".join(str(ip.get("ip_address")) for ip in ips if ip.get("ip_address")),
        "manufacturer": host.get("manufacturer"),
        "model": host.get("model"),
        "serial_number": host.get("serial_number"),
        "last_seen_at": host.get("last_seen_at"),
        "stale": host.get("stale", ""),
        "hidden": host.get("hidden"),
        "tags": host.get("tags") or [],
    }


def cmd_version(args: argparse.Namespace, client: Client) -> None:
    result = client.data("GET", "/api/version", authenticated=False)
    output(result, args.json)


def cmd_networks(args: argparse.Namespace, client: Client) -> None:
    rows = list_networks(client)
    if args.json:
        output(rows, True)
    else:
        render_table(rows, [("name", "NAME"), ("id", "ID"), ("effective_stale_after_hours", "STALE HOURS")])


def cmd_hosts(args: argparse.Namespace, client: Client) -> None:
    params = {
        "limit": 0,
        **scope_params(client.uses_sites(), args.network),
        "search": args.search,
        "stale": args.stale,
        "include_children": True,
    }
    rows = [host_summary(host) for host in (client.data("GET", "/api/v1/hosts", params=params) or [])]
    if args.json:
        output(rows, True)
    else:
        render_table(rows, [("name", "NAME"), ("ips", "IP"), ("manufacturer", "VENDOR"), ("model", "MODEL"), ("last_seen_at", "LAST SEEN"), ("id", "ID")])


def cmd_services(args: argparse.Namespace, client: Client) -> None:
    modern = client.uses_sites()
    host_filter = ({"host_ids": [args.host]} if modern else {"host_id": args.host}) if args.host else {}
    params = {
        "limit": 0,
        **scope_params(modern, args.network),
        **host_filter,
        "search": args.search,
        "stale": args.stale,
    }
    rows = client.data("GET", "/api/v1/services", params=params) or []
    if args.json:
        output(rows, True)
    else:
        render_table(rows, [("name", "NAME"), ("service_definition", "DEFINITION"), ("host_id", "HOST ID"), ("last_seen_at", "LAST SEEN"), ("id", "ID")])


def cmd_aps(args: argparse.Namespace, client: Client) -> None:
    rows = [host_summary(host) for host in get_unifi_aps(client, args.network)]
    if args.json:
        output({"count": len(rows), "hosts": rows}, True)
    else:
        print(f"UniFi AP hosts: {len(rows)}")
        render_table(rows, [("name", "NAME"), ("ips", "IP"), ("model", "MODEL"), ("last_seen_at", "LAST SEEN"), ("id", "HOST ID")])


def cmd_discoveries(args: argparse.Namespace, client: Client) -> None:
    modern = client.uses_sites()
    params = {
        "limit": args.limit,
        **scope_params(modern, args.network),
        "historical": args.historical,
        "order_by": "updated_at",
        "order_direction": "desc",
    }
    path = "/api/v1/discoveries" if modern else "/api/v1/discovery"
    rows = client.data("GET", path, params=params) or []
    if args.json:
        output(rows, True)
    else:
        render_table(rows, [("name", "NAME"), ("status", "STATUS"), ("updated_at", "UPDATED"), ("id", "ID")])


def cmd_tags_list(args: argparse.Namespace, client: Client) -> None:
    rows = list_tags(client)
    if args.json:
        output(rows, True)
    else:
        render_table(rows, [("name", "NAME"), ("color", "COLOR"), ("description", "DESCRIPTION"), ("id", "ID")])


def cmd_tags_ensure(args: argparse.Namespace, client: Client) -> None:
    existing = find_tag(client, args.name)
    if existing:
        if args.json:
            output({"changed": False, "tag": existing}, True)
        else:
            print(f"Tag already exists: {existing.get('name')} ({existing.get('id')})")
        return
    if not args.apply:
        output({"changed": False, "dry_run": True, "would_create": args.name}, args.json)
        return
    require_legacy_write_schema(args, client)
    created = create_tag(client, args.name, args.description, args.color, args.network)
    if args.json:
        output({"changed": True, "tag": created}, True)
    else:
        print(f"Created tag: {created.get('name')} ({created.get('id')})")


def cmd_tag_unifi_aps(args: argparse.Namespace, client: Client) -> None:
    require_legacy_write_schema(args, client)
    hosts = get_unifi_aps(client, args.network)
    host_ids = [str(host["id"]) for host in hosts if host.get("id")]
    tag = find_tag(client, args.tag)
    already = set()
    if tag:
        already = {str(host["id"]) for host in hosts if tag.get("id") in (host.get("tags") or [])}
    pending_ids = [host_id for host_id in host_ids if host_id not in already]
    summary = {
        "tag": args.tag,
        "tag_exists": tag is not None,
        "matched_hosts": len(host_ids),
        "already_tagged": len(already),
        "pending": len(pending_ids),
        "hosts": [host_summary(host) for host in hosts],
    }
    if not args.apply:
        summary["dry_run"] = True
        output(summary, args.json)
        return
    if not host_ids:
        summary["changed"] = False
        output(summary, args.json)
        return
    if tag is None:
        tag = create_tag(client, args.tag, args.description, args.color, args.network)
        summary["tag_exists"] = True
        summary["created_tag"] = True
    if pending_ids:
        client.data(
            "POST",
            "/api/v1/tags/assign/bulk-add",
            data={"entity_type": "Host", "entity_ids": pending_ids, "tag_id": tag["id"]},
        )
    summary.update({"changed": bool(pending_ids) or bool(summary.get("created_tag")), "tag_id": tag["id"]})
    output(summary, args.json)


def cmd_normalize_unifi_service_order(args: argparse.Namespace, client: Client) -> None:
    require_legacy_write_schema(args, client)
    hosts = get_unifi_aps(client, args.network)
    planned = []
    for host in hosts:
        service_inputs, before, after = reordered_service_payload(host)
        if before != after:
            planned.append(
                {
                    "host": host,
                    "service_inputs": service_inputs,
                    "before": before,
                    "after": after,
                }
            )
    summary: dict[str, Any] = {
        "matched_hosts": len(hosts),
        "already_unifi_first": len(hosts) - len(planned),
        "pending": len(planned),
        "hosts": [
            {
                "id": item["host"]["id"],
                "name": item["host"]["name"],
                "before": item["before"],
                "after": item["after"],
            }
            for item in planned
        ],
    }
    if not args.apply:
        summary["dry_run"] = True
        output(summary, args.json)
        return

    changed = []
    for item in planned:
        host = item["host"]
        payload = host_reorder_request(host, item["service_inputs"])
        try:
            client.data("PUT", f"/api/v1/hosts/{host['id']}", data=payload)
            updated = client.data("GET", f"/api/v1/hosts/{host['id']}")
            verify_reordered_host(host, updated)
        except ScanopyError as exc:
            raise ScanopyError(
                f"Stopped after updating {len(changed)} host(s); failed on {host.get('name')}: {exc}"
            ) from None
        changed.append(host["name"])
    summary.update({"changed": len(changed), "changed_hosts": changed})
    output(summary, args.json)


def resolve_switch(client: Client, selector: str, network_id: str | None) -> dict[str, Any]:
    try:
        host_id = str(uuid.UUID(selector))
    except ValueError:
        params = {"search": selector, **scope_params(client.uses_sites(), network_id),
                  "limit": 0, "include_children": True}
        hosts = client.data("GET", "/api/v1/hosts", params=params) or []
        wanted = selector.rstrip(".").casefold()
        matches = []
        for host in hosts:
            labels = [host.get("name"), host.get("hostname"), host.get("display_name")]
            labels.extend(entry.get("ip_address") for entry in host.get("ip_addresses") or [])
            if any(str(label).rstrip(".").casefold() == wanted for label in labels if label):
                matches.append(host)
        if not matches:
            raise ScanopyError(f"No exact host name or IP match: {selector}")
        if len(matches) != 1:
            candidates = ", ".join(str(host["id"]) for host in matches)
            raise ScanopyError(f"Ambiguous host {selector!r}; use a host UUID or --network. Candidates: {candidates}")
        host_id = matches[0]["id"]
    host = client.data("GET", f"/api/v1/hosts/{host_id}", params={"include_children": True})
    if not host or (network_id and (host.get("site_id") or host.get("network_id")) != network_id):
        raise ScanopyError("Host not found in the requested site or network")
    return host


def normalized_mac(value: str) -> str:
    return value.replace(":", "").replace("-", "").replace(".", "").casefold()


def switch_port_report(client: Client, host: dict[str, Any], active_only: bool) -> dict[str, Any]:
    interfaces = host.get("interfaces") or []
    interfaces = sorted(interfaces, key=lambda row: (row.get("if_index") or 0, row.get("if_name") or ""))
    interfaces = [row for row in interfaces if not active_only or row.get("oper_status") == "Up"]
    macs = {normalized_mac(mac) for row in interfaces for mac in row.get("fdb_macs") or []}
    modern = bool(host.get("site_id"))
    network = host.get("site_id") or host.get("network_id")
    if not network:
        raise ScanopyError("Cannot determine the host's site or network")
    params = {"limit": 0, **scope_params(modern, network)}
    vlans = {}
    if any(row.get("native_vlan_id") for row in interfaces):
        vlans = {vlan["id"]: vlan for vlan in client.data("GET", "/api/v1/vlans", params=params) or []}
    matches: dict[str, list[dict[str, Any]]] = {}
    if macs:
        hosts = client.data("GET", "/api/v1/hosts", params={**params, "include_children": False}) or []
        names = {row["id"]: row.get("hostname") or row.get("name") for row in hosts}
        ip_params = {"limit": 0, **scope_params(modern, network, singular=True)}
        for entry in client.data("GET", "/api/v1/ip-addresses", params=ip_params) or []:
            mac = normalized_mac(entry.get("mac_address") or "")
            if mac not in macs:
                continue
            host_id = entry.get("host_id")
            match = {"host_id": host_id, "name": names.get(host_id), "ip": entry.get("ip_address")}
            group = matches.setdefault(mac, [])
            if match not in group:
                group.append(match)

    ports = []
    for row in interfaces:
        vlan = vlans.get(row.get("native_vlan_id")) or {}
        port_id = row.get("lldp_port_id") or {}
        neighbor = row.get("neighbor")
        peer_data = None
        if modern and row.get("id"):
            peer_data = client.data("GET", f"/api/v1/interfaces/{row['id']}/neighbours") or {}
        ports.append({
            "port": row.get("if_name") or row.get("if_descr"),
            "description": row.get("if_alias"),
            "admin": row.get("admin_status"), "link": row.get("oper_status"),
            "speed_bps": row.get("speed_bps"),
            "native_vlan_id": row.get("native_vlan_id"), "native_vlan": vlan.get("vlan_number"),
            "last_seen_at": row.get("last_seen_at"),
            "neighbor": {
                "name": row.get("lldp_sys_name") or row.get("cdp_device_id"),
                "port": port_id.get("value") or row.get("cdp_port_id"),
                "description": row.get("lldp_port_desc"),
                "reference": neighbor,
            },
            "neighbor_details": peer_data,
            "learned_macs_reported": "fdb_macs" in row,
            "learned_macs": [
                {"mac": mac, "inventory_matches": matches.get(normalized_mac(mac), [])}
                for mac in row.get("fdb_macs") or []
            ],
        })
    return {"source": "scanopy_inventory", "live": False, "host_id": host["id"],
            ("site_id" if modern else "network_id"): network,
            "host": host.get("hostname") or host.get("display_name") or host.get("name"),
            "last_seen_at": host.get("last_seen_at"), "ports": ports}


def cmd_switch_ports(args: argparse.Namespace, client: Client) -> None:
    host = resolve_switch(client, args.host, args.network)
    report = switch_port_report(client, host, args.active_only)
    if args.json:
        output(report, True)
        return
    print(f"{report['host'] or report['host_id']} — Scanopy inventory (not live); "
          f"host last seen: {report['last_seen_at'] or 'unknown'}")
    print("Learned MACs can be stale or belong to devices behind the port. Blank fields are not proof of absence.")
    rows = []
    for port in report["ports"]:
        peer = port["neighbor"]
        devices = []
        for learned in port["learned_macs"]:
            labels = [match["name"] or match["ip"] for match in learned["inventory_matches"]]
            devices.append("/".join(dict.fromkeys(filter(None, labels))) or learned["mac"])
        details = port["neighbor_details"] or {}
        peers = [" ".join(filter(None, (peer["name"], peer["port"])))]
        for candidate in details.get("candidates") or []:
            evidence = (candidate.get("base") or {}).get("evidence") or {}
            port_id = (evidence.get("lldp_port_id") or {}).get("value") or evidence.get("cdp_port_id")
            label = evidence.get("lldp_sys_name") or evidence.get("cdp_device_id")
            peers.append(" ".join(filter(None, (label, port_id))))
        peers = list(dict.fromkeys(filter(None, peers)))
        if not peers and details.get("neighbours"):
            peers = [f"{len(details['neighbours'])} resolved (see --json)"]
        rows.append({**port, "neighbor_label": ", ".join(peers), "devices": ", ".join(devices)})
    render_table(rows, [("port", "PORT"), ("link", "LINK"), ("admin", "ADMIN"),
                        ("native_vlan", "NATIVE VLAN"), ("description", "DESCRIPTION"),
                        ("neighbor_label", "NEIGHBOR"), ("devices", "LEARNED (see --json for full list)"),
                        ("last_seen_at", "LAST SEEN")])


def cmd_raw(args: argparse.Namespace, client: Client) -> None:
    method = args.method.upper()
    if method not in {"GET", "HEAD"} and not args.apply:
        raise ScanopyError("Mutating raw requests require --apply")
    data = None
    if args.data is not None:
        try:
            data = json.loads(args.data)
        except json.JSONDecodeError as exc:
            raise ScanopyError(f"Invalid JSON passed to --data: {exc}") from None
    params: dict[str, Any] = {}
    for item in args.query:
        if "=" not in item:
            raise ScanopyError(f"Query parameter must be KEY=VALUE: {item}")
        key, value = item.split("=", 1)
        if key in params:
            previous = params[key]
            params[key] = previous + [value] if isinstance(previous, list) else [previous, value]
        else:
            params[key] = value
    result = client.request(method, args.path, params=params, data=data)
    output(result, True)


def add_json(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--json", action="store_true", help="print machine-readable JSON")


def add_scope(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--site", "--network", dest="network", help="site or legacy network UUID")


def build_parser(config: dict[str, Any] | None = None) -> argparse.ArgumentParser:
    config = config or {}
    parser = argparse.ArgumentParser(description="Secure CLI for the Scanopy API")
    parser.add_argument(
        "--config",
        default=os.environ.get("SCANOPY_CONFIG", DEFAULT_CONFIG_FILE),
        help="JSON config file (default: ~/.config/scanopy/config.json)",
    )
    parser.add_argument(
        "--url",
        default=os.environ.get("SCANOPY_URL") or config.get("url") or DEFAULT_URL,
        help="Scanopy base URL (CLI > SCANOPY_URL > config file > loopback default)",
    )
    parser.add_argument(
        "--token-file",
        default=os.environ.get("SCANOPY_TOKEN_FILE") or config.get("token_file") or DEFAULT_TOKEN_FILE,
        help="mode-0600 file containing a user API key",
    )
    parser.add_argument(
        "--ca-file",
        default=os.environ.get("SCANOPY_CA_FILE") or config.get("ca_file"),
        help="optional PEM CA file for the Scanopy TLS connection",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("version", help="show server and API versions (no authentication)")
    add_json(p); p.set_defaults(func=cmd_version)

    p = sub.add_parser("sites", aliases=["networks"], help="list accessible sites (networks on older servers)")
    add_json(p); p.set_defaults(func=cmd_networks)

    p = sub.add_parser("hosts", help="list or search hosts")
    add_scope(p)
    p.add_argument("--search", help="free-text search")
    p.add_argument("--stale", choices=("true", "false"), help="filter by staleness")
    add_json(p); p.set_defaults(func=cmd_hosts)

    p = sub.add_parser("switch-ports", help="show ports and neighbors from Scanopy inventory (not live)")
    p.add_argument("host", help="exact host name, IP address, or host UUID")
    add_scope(p)
    p.add_argument("--active-only", action="store_true", help="show only interfaces last reported up")
    add_json(p); p.set_defaults(func=cmd_switch_ports)

    p = sub.add_parser("services", help="list or search services")
    add_scope(p)
    p.add_argument("--host", help="host UUID")
    p.add_argument("--search", help="free-text search")
    p.add_argument("--stale", choices=("true", "false"), help="filter by staleness")
    add_json(p); p.set_defaults(func=cmd_services)

    p = sub.add_parser("aps", help="list hosts with the exact Unifi Access Point service definition")
    add_scope(p)
    add_json(p); p.set_defaults(func=cmd_aps)

    p = sub.add_parser("discoveries", help="list discovery configurations or history")
    add_scope(p)
    p.add_argument("--historical", choices=("true", "false"), help="true for completed runs, false for configurations")
    p.add_argument("--limit", type=int, default=20)
    add_json(p); p.set_defaults(func=cmd_discoveries)

    p_tags = sub.add_parser("tags", help="list or create tags")
    tags_sub = p_tags.add_subparsers(dest="tags_command", required=True)
    p = tags_sub.add_parser("list", help="list tags")
    add_json(p); p.set_defaults(func=cmd_tags_list)
    p = tags_sub.add_parser("ensure", help="ensure a tag exists; dry-run unless --apply")
    p.add_argument("name")
    p.add_argument("--description")
    p.add_argument("--color", choices=COLORS, default="Yellow")
    add_scope(p)
    p.add_argument("--apply", action="store_true")
    add_json(p); p.set_defaults(func=cmd_tags_ensure)

    p = sub.add_parser("tag-unifi-aps", help="bulk-tag all detected UniFi AP hosts; dry-run unless --apply")
    p.add_argument("tag")
    add_scope(p)
    p.add_argument("--description", default="Automatically assigned to hosts detected as UniFi access points")
    p.add_argument("--color", choices=COLORS, default="Green")
    p.add_argument("--apply", action="store_true")
    add_json(p); p.set_defaults(func=cmd_tag_unifi_aps)

    p = sub.add_parser(
        "normalize-unifi-service-order",
        help="put Unifi Access Point first on detected AP hosts; dry-run unless --apply",
    )
    add_scope(p)
    p.add_argument("--apply", action="store_true")
    add_json(p); p.set_defaults(func=cmd_normalize_unifi_service_order)

    p = sub.add_parser("raw", help="call an API endpoint; mutations require --apply")
    p.add_argument("method")
    p.add_argument("path")
    p.add_argument("--query", action="append", default=[], metavar="KEY=VALUE")
    p.add_argument("--data", help="JSON request body")
    p.add_argument("--apply", action="store_true")
    p.set_defaults(func=cmd_raw)

    return parser


def normalize_args(args: argparse.Namespace) -> None:
    for field in ("stale", "historical"):
        if hasattr(args, field):
            value = getattr(args, field)
            if value is not None:
                setattr(args, field, value == "true")


def main() -> int:
    try:
        bootstrap = argparse.ArgumentParser(add_help=False)
        bootstrap.add_argument(
            "--config",
            default=os.environ.get("SCANOPY_CONFIG", DEFAULT_CONFIG_FILE),
        )
        bootstrap_args, _ = bootstrap.parse_known_args()
        config = load_config(bootstrap_args.config)
        parser = build_parser(config)
        args = parser.parse_args()
        normalize_args(args)
        client = Client(args.url, args.token_file, args.ca_file)
        args.func(args, client)
        return 0
    except ScanopyError as exc:
        eprint(f"ERROR: {exc}")
        return 2
    except KeyboardInterrupt:
        eprint("Interrupted.")
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
