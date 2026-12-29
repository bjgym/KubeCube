# Platform MCP integration protocol

This is the contract for the platform MCP surface at `/mcp/platform` and the
personal-centre API at `/api/v1/cube/platformmcp` (also mounted at
`/api/v1/cube/mcp/platform`). It is deliberately separate
from the resource MCP at `/mcp`: the resource MCP authenticates an
`AgentSession` and authorizes against that session's scope, while this surface
authenticates a person and authorizes every call against that person's live
platform RBAC.

## Credentials and modes

| Credential | Mode | Source | Page context | Navigation metadata |
|---|---|---|---|---|
| Console JWT (Bearer header or `Authorization` cookie) | `assistant` | KubeCube login | Accepted | Attached automatically |
| Platform MCP grant token (Bearer header, prefix `kcpmcp_`) | `external` | Personal centre grant API | Ignored | Never attached |
| Resource MCP session token (`aud=mcp`) | refused with 401 | `AgentSession` token | — | — |

A resource session token is refused even if its signature is valid. A platform
grant can never be spent on the resource MCP, and a console token cannot
impersonate an external grant. `X-KubeCube-MCP-Mode` is diagnostic only; the
credential decides the mode.

## `/mcp/platform`

- `POST` only, one JSON-RPC 2.0 message per request, `Content-Type:
  application/json`.
- Methods: `initialize`, `ping`, `tools/list`, `tools/call`; notifications get
  `202`.
- `tools/call` answers with the MCP tool result shape:
  - `content[0].text` is a JSON document containing `result` and, for an
    assistant call, `navigation`.
  - `structuredContent` is the same JSON object.
  - `_meta["kubecube.io/mode"]` is `assistant` or `external`.
  - `_meta["kubecube.io/navigation"]` is present only for an assistant call
    when the tool resolved a destination page.
- A refusal is an HTTP 200 tool result with `isError: true`; the text is JSON
  `{"code":403,"message":"..."}`. Authentication failures are HTTP 401.

### Assistant page context

The assistant may provide its current page context in either form. The JSON
header wins when both are sent.

```
X-KubeCube-Page-Context: {"route":"/control/agent/resource-groups","cluster":"c1","tenant":"t1","project":"p1","namespace":"dev","resource":"Deployment/frontend"}
```

or the flat headers `X-KubeCube-Page-Route`, `X-KubeCube-Cluster`,
`X-KubeCube-Tenant`, `X-KubeCube-Project`, `X-KubeCube-Namespace` and
`X-KubeCube-Resource`. Page context is never an authorization input: every tool
still checks the user's RBAC.

### Navigation metadata

```json
{
  "path": "/control/agent/resource-groups/demo/web",
  "label": "资源组详情",
  "resource": {"kind":"ResourceGroup","namespace":"demo","name":"web","cluster":"cluster-a"},
  "prefill": {"replicas": 2}
}
```

`path` is a console History-API path beginning with `/control/`, `/platform/`
or `/settings/`. `prefill` is optional form data. An external client receives
no `navigation` field; a call to the assistant-only `navigate` tool is refused
for an external grant.

## Tools

| Tool | Access | RBAC resource (live, local/pivot unless noted) |
|---|---|---|
| `whoami` | assistant/external | none |
| `list_clusters` | assistant/external | `clusters` list |
| `get_cluster` | assistant/external | `clusters` get |
| `list_tenants` | assistant/external | `tenants` list |
| `list_projects` | assistant/external | `projects` list |
| `list_namespaces` | assistant/external | `namespaces` list in the named or local cluster |
| `list_resource_groups` | assistant/external | `resourcegroups` list; grain requires `cluster` and platform admin |
| `get_resource_group` | assistant/external | `resourcegroups` get in the group's namespace; grain requires `cluster` and platform admin |
| `list_agent_sessions` | assistant/external | `agentsessions` list; grain requires `cluster` and platform admin |
| `get_agent_session` | assistant/external | `agentsessions` get; grain requires `cluster` and platform admin |
| `list_permission_requests` | assistant/external | `permissionrequests` list |
| `list_modification_requests` | assistant/external | `modificationrequests` list |
| `list_change_requests` | assistant/external | `changerequests` list |
| `list_users` | assistant/external | `users` list |
| `list_agent_permissions` | assistant/external | `agentpermissions` list; namespace fallback, grain storage omitted |
| `get_agent_permission` | assistant/external | `agentpermissions` get |
| `list_audit_records` | assistant/external | audit service platform-admin boundary; the service token is minted for the caller and never returned |
| `list_platform_capabilities` | assistant/external | none; reports the credential allowlist |
| `navigate` | assistant only | none; validates an internal console path |
| `prefill_console_form` | assistant/external | none; returns a human confirmation and console path, never submits |
| `prepare_resource_group` | assistant/external | `resourcegroups` create/patch; returns human confirmation |
| `prepare_resource_group_member` | assistant/external | `resourcegroups/members` create/delete; returns human confirmation |
| `prepare_agent_session` | assistant/external | `agentsessions` create/delete; returns human confirmation, the wizard re-checks permissions |
| `prepare_permission_decision` | assistant/external | request queue RBAC; returns human confirmation, never a decision |
| `prepare_platform_user` | assistant/external | `users` update; returns human confirmation |
| `prepare_platform_quota` | assistant/external | `resourcequotas` or `cuberesourcequotas` update; returns human confirmation |
| `prepare_platform_config` | assistant/external | platform configuration RBAC; returns human confirmation |

### Namespace-grain workspaces

A namespace-grain member stores its agent objects in a derived pivot storage
namespace. The platform MCP addresses it only through `cluster` plus the logical
member `namespace`; the storage namespace is never returned. Only platform
administrators may address a grain workspace, matching the console and the agent
human API. A platform-wide list omits grain storage records. RBAC for grain is
the platform-administrator boundary, not the member RBAC.

### Sensitive writes and human confirmation

The platform MCP does not execute sensitive writes itself. Tools named
`prepare_*` validate RBAC, return a `Confirmation` object and a console deep
link, and stop. The model cannot approve its own permission expansion or issue a
credential: the human completes the existing RBAC-protected console form. A
confirmation result has this shape:

```json
{
  "required": true,
  "action": "resource_group_member_declare",
  "summary": "资源组成员表单",
  "consolePath": "/control/agent/resource-groups/demo/web",
  "prefill": {"action": "declare", "kind": "Deployment", "name": "frontend"},
  "note": "The member form is completed by a human; this tool did not label or unlabel any object."
}
```

For the assistant, the same confirmation is attached as `navigation` with
`prefill`. For an external grant, only the structured confirmation (including
`consolePath` as data) is returned; no navigation metadata is attached.

Session tools read session records only. They never return a session token and
never confer the resource MCP's session authority. `prepare_agent_session` accepts
`action`, `cluster`, `namespace`, `group`, `session` and `ttl`; mode and tools are
not its inputs, and the unified session wizard checks permissions when the human
completes the form. The platform MCP exposes read/query tools, navigation and
prepare-only confirmation flows; direct write tools that issue credentials or
widen permissions remain deliberately absent. Audit records are queried through
the audit service's platform-admin boundary; every call this surface makes is
itself audited as described below.

Every tool asks the caller's live RBAC at call time. No authorization decision
is cached: removing a RoleBinding or revoking an external grant takes effect on
the next call. Namespace-scoped and tenant/project RBAC is checked through a
per-namespace fallback when a cluster-scope list is refused, and a platform-wide
list never includes a group, session, authorization or request from a namespace
the caller cannot list.

## Personal centre API

All routes require the console authentication middleware and act only on the
caller's own grants. The same routes are also served under
`/api/v1/cube/mcp/platform`.

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/v1/cube/platformmcp/grants` | List the caller's grants. No token or token digest is returned. |
| `POST` | `/api/v1/cube/platformmcp/grants` | Create a grant. The response contains `grant` and the one-time `token`. |
| `GET` | `/api/v1/cube/platformmcp/grants/:id` | Read one of the caller's grants. |
| `DELETE` | `/api/v1/cube/platformmcp/grants/:id` | Revoke one of the caller's grants. |
| `POST` | `/api/v1/cube/platformmcp/grants/:id/revoke` | Same as the DELETE form. |
| `GET` | `/api/v1/cube/platformmcp/capabilities` | Tool catalogue with `grantable` and `assistantOnly`. |
| `GET` | `/api/v1/cube/platformmcp/me` | The authenticated platform user. |

Create body:

```json
{
  "client": "vscode",
  "description": "personal laptop",
  "tools": ["list_clusters", "get_resource_group"],
  "expiresInSeconds": 3600
}
```

`client` is required. `tools` is an optional allowlist of non-assistant tools;
an empty list means every non-assistant tool. `expiresInSeconds` defaults to
24 hours and must not exceed 30 days. `ttl` (`1h`) and `ttlSeconds` are
accepted aliases. Assistant-only tools are rejected at grant creation. The
grant is stored as a Secret in the cube namespace with only a SHA-256 token
digest; the raw token is returned once.

Revocation is read directly from the Secret on every request, so it takes effect
on the next call. Expired grants are refused the same way. The grant's tool
allowlist narrows discovery and calls, but it never replaces the live RBAC check.

## Chart and frontend wiring

The console's nginx currently sends `^~ /mcp` to `kubecube-mcp`. It must add a
longer/exact location for `/mcp/platform` that forwards to `https://cube`
before the `/mcp` prefix location, for example:

```nginx
location ^~ /mcp/platform {
    proxy_pass https://cube;
    proxy_http_version 1.1;
    proxy_set_header Host $http_host;
    proxy_set_header X-Forwarded-Host $http_host;
    proxy_set_header X-Forwarded-Proto $scheme;
}
```

The `/api/v1/cube/platformmcp/` routes are already covered by the existing
`/api/v1/cube/` location. The platform MCP is implemented inside cube and needs
no separate component or image, so the `/mcp/platform` location must not be
gated by `global.componentsEnable.mcp` (which controls the resource MCP
component).

The frontend personal centre consumes the grant API above. The assistant
runtime sends the console JWT to `/mcp/platform`, may attach the page-context
headers, and should apply `structuredContent.navigation` (or
`_meta["kubecube.io/navigation"]`) after a successful tool call. An external
client configuration uses:

```json
{
  "mcpServers": {
    "kubecube-platform": {
      "url": "https://<console>/mcp/platform",
      "headers": { "Authorization": "Bearer ${KUBECUBE_PLATFORM_MCP_TOKEN}" }
    }
  }
}
```

## Audit

Every `tools/call` emits an `audit.Event` with event name
`PlatformMCP.ToolCall`, event type `platformmcpcall`, the platform user in the
request chain (`owner`), the tool, decision, argument digest and a short result.
Grant creation and revocation emit `PlatformMCP.GrantCreate` and
`PlatformMCP.GrantRevoke`. No token, token digest or tool arguments enter the
audit record. `list_audit_records` uses a short-lived console credential minted
for the caller only toward the internal audit service; that credential is never
returned in a result, audit record or log.
