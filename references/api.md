# Scanopy API reference notes

These notes cover Scanopy Community 0.17.8 and 0.20.1. The live schema is authoritative:

```text
<configured-scanopy-url>/openapi-public.json
https://scanopy.net/docs/api/
```

Do not hard-code the VM address. Read the URL from `~/.config/scanopy/config.json`, `SCANOPY_URL`, or the helper's `--url` option.

## Authentication and limits

- User API key header: `Authorization: Bearer scp_u_...`
- API prefix: `/api/v1/`
- For a private PKI, configure a trusted PEM CA file through `ca_file`, `SCANOPY_CA_FILE`, or `--ca-file`. Keep certificate verification enabled and use the final HTTPS URL; the CLI rejects redirects.
- API keys can be permission-limited, network-scoped, expired, disabled, and rotated.
- Default documented rate limit: 300 requests/minute, burst 150.
- List endpoints support `limit` (1-1000; `0` means no limit) and `offset`.
- Many list endpoints support `network_id`, `search`, `tag_ids`, `stale`, and ordering filters.
- API v1 is still pre-1.0 and may change between Scanopy releases.

Standard response envelope:

```json
{
  "success": true,
  "data": [],
  "meta": {
    "api_version": 1,
    "server_version": "0.17.8"
  }
}
```

Paginated list responses add `meta.pagination`.

## Common public resources

```text
GET  /api/version
GET  /api/v1/networks
GET  /api/v1/hosts
GET  /api/v1/services
GET  /api/v1/interfaces
GET  /api/v1/ip-addresses
GET  /api/v1/ports
GET  /api/v1/subnets
GET  /api/v1/vlans
GET  /api/v1/discovery
GET  /api/v1/discovery/active-sessions
GET  /api/v1/tags
GET  /api/v1/topology
GET  /api/v1/snapshots
```

Prefer `include_children=false` on host queries when only host identity is needed. The helper requests children where IP-address display is useful.

On 0.20.1 use `/api/v1/sites`, `/api/v1/discoveries`, and `/api/v1/topologies` instead of their older counterparts above. Hosts expose `site_id` rather than `network_id`. The host, service, discovery and VLAN list filters take `site_ids`; interfaces and IP addresses use `site_id`. Read neighbor references and raw evidence via `GET /api/v1/interfaces/{id}/neighbours`. An empty neighbor response does not prove the port has no physical neighbor.

## Tagging

The payload examples below are for 0.17.8. Built-in write helpers are disabled on the sites API until the newer payloads have been verified.

Useful endpoints:

```text
POST /api/v1/tags                    # Admin: organization-wide tag creation
POST /api/v1/tags/assign/bulk-add    # Member: assign an existing tag
POST /api/v1/tags/assign/bulk-remove
PUT  /api/v1/tags/assign
```

Bulk-add request:

```json
{
  "entity_type": "Host",
  "entity_ids": ["host-uuid"],
  "tag_id": "tag-uuid"
}
```

Bulk-add is additive and silently skips entities that already have the tag. `PUT /tags/assign` replaces every tag on one entity and is therefore inappropriate for normal additive workflows.

A tag creation payload in 0.17.8 includes its organization and UI sentinel values:

```json
{
  "id": "00000000-0000-0000-0000-000000000000",
  "created_at": "1970-01-01T00:00:00Z",
  "updated_at": "1970-01-01T00:00:00Z",
  "name": "role:ap",
  "description": "UniFi access points",
  "color": "Green",
  "is_application": false,
  "organization_id": "organization-uuid"
}
```

The helper resolves the organization ID from an accessible network.

## UniFi AP matching

Authenticated UniFi discovery creates a service with:

```text
service_definition = "Unifi Access Point"
category           = "Network Access"
```

`Network Access` is broader and can include switches or other access devices. For AP-only automation, match the exact service definition, collect its unique `host_id` values, and tag those Host entities.

## Adding helper workflows

1. Read `/openapi-public.json` from the running server.
2. Verify the exact path, query encoding, request body, and response schema.
3. Implement reads first.
4. Make mutations dry-run by default and require `--apply`.
5. Prefer idempotent operations (`ensure`, bulk-add) over replacing state.
6. Never expose bearer tokens or credential secrets in errors/output.
7. Test against the pinned Scanopy version before applying changes.
