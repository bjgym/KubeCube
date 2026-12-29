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
  "resource": {"kind":"ResourceGroup","namespace":"demo","name":"web","cluster":"cluster-a"}
}
```

`path` is a console History-API path beginning with `/control/`, `/platform/`
or `/settings/`. An external client receives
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
| `prepare_resource_group` | assistant/external | `resourcegroups` create/patch; returns human confirmation |
| `prepare_resource_group_member` | assistant/external | `resourcegroups/members` create/delete; returns human confirmation |
| `prepare_agent_session` | assistant/external | `agentsessions` create/delete; returns human confirmation, the wizard re-checks permissions |
| `prepare_permission_decision` | assistant/external | request queue RBAC; returns human confirmation, never a decision |
| `prepare_platform_user` | assistant/external | `users` create; prepares a username only |

### Namespace-grain workspaces

A namespace-grain member stores its agent objects in a derived pivot storage
namespace. The platform MCP addresses it only through `cluster` plus the logical
member `namespace`; the storage namespace is never returned. Only platform
administrators may address a grain workspace, matching the console and the agent
human API. A platform-wide list omits grain storage records. RBAC for grain is
the platform-administrator boundary, not the member RBAC.

### Form actions and handoff

The five `prepare_*` tools validate the action, resolve its target and
check the owner's live permissions. They never submit a business request or
issue a credential. Use `navigate` in the console for other pages, including
quotas, membership and settings. It accepts no form fields. Clients should
refresh `tools/list` after upgrading. A removed tool in an existing grant
does not authorize any replacement.

The assistant may omit scope supplied by the current page and fill from a
matching selected group, session, member or approval. Its result names the
form and console path. For example, an assistant preparing a new session may
receive the following result before the user supplies a name.

```json
{
  "draftId": "d8bc188c-f16b-42dc-9da7-ea8c113d24ba",
  "action": "agent_session_create",
  "target": {"cluster":"c1","namespace":"dev","group":"web","uid":"group-uid"},
  "fields": {"ttl":"3h"},
  "missingFields": ["session"],
  "permission": {"allowed":true},
  "form": "agent_session_create",
  "consolePath": "/control/agent/resource-groups/dev/web?cluster=c1",
  "requiresHumanSubmit": true
}
```

An external grant must identify the target explicitly. It receives the
action, target, fields, missing fields, permission result, instructions
and a `handoff` with `openUrl` and `expiresAt`. There is no automatic
navigation. Forward the link privately to the original user. The link
opens the console and expires after ten minutes or when the grant expires,
whichever comes first. Only the owner's authenticated console can redeem
it via `POST /api/v1/cube/platformmcp/handoffs/consume` with `{"ref":"…"}`.
A successful redemption consumes the reference. Refreshing the link cannot
recover a consumed draft. Request a new draft if necessary.

Redemption checks ownership, grant scope, target identity and current
permissions again. The console loads the same existing form. Passwords
are entered by the user only in the form. Approvals open the specific
request without choosing a decision. Every business submission still goes
through the original API, including authorization and approval checks.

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
browser client sends the console JWT to `/mcp/platform`, may attach the page-context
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

The preparation event identifies the mode, owner, external grant when present,
action and draft ID. The console carries the draft ID to the final write
as `X-KubeCube-Draft-ID` for correlation with the actual user and target.
It conveys no permission. Keep the redemption reference and draft contents
out of logs and audit records.

Every `tools/call` emits an `audit.Event` with event name
`PlatformMCP.ToolCall`, event type `platformmcpcall`, the platform user in the
request chain (`owner`), the tool, decision, argument digest and a short result.
Grant creation and revocation emit `PlatformMCP.GrantCreate` and
`PlatformMCP.GrantRevoke`. No token, token digest or tool arguments enter the
audit record. `list_audit_records` uses a short-lived console credential minted
for the caller only toward the internal audit service; that credential is never
returned in a result, audit record or log.
