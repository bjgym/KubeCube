# The agent surface

KubeCube exposes a read-and-propose surface for AI sessions, and an MCP endpoint
in front of it. This document says what a session can do, how a decision is made,
and which parts of the surface are deliberately absent.

## What exists

Six custom resources in the `app.kubecube.io/v1` group:

| Resource | What it is |
|---|---|
| `ResourceGroup` | A named set of workloads in one member cluster. It is the unit a person manages; it stores no authorization of its own. |
| `AgentSession` | One AI session: an owner, a group, a mode, the tools it may use, and (for a sandbox session) the namespace it writes in. |
| `AgentPermission` | An authorization: namespaces, kinds, labels, annotations, objects and tools, with an effect and an optional TTL. |
| `PermissionRequest` | A session asking for scope it does not hold. Approval produces an `AgentPermission`. |
| `ChangeRequest` | A validated change handed to a person to land. The platform applies nothing itself. |
| `AgentSandboxNetworkPolicy` | The egress reach allowed to a group's or one session's sandboxes; ingress and egress are denied by default. |

A group's usability is stated as a `Ready` condition, not as its phase word.
A `Pending` phase does not move on its own: a group holds whatever people
declare into it, so the ready condition is what a caller reads —

- `Ready=True` (`MembersDeclared`): the declared members and their owner
  chains are the group's reach.
- `Ready=False, NoMembers`: nothing has been declared yet. Reads reach
  nothing; the fix is a person declaring a member, not waiting.
- `Ready=False, InventoryDegraded`: the inventory is untrustworthy — a member
  lost its label or another group's member stopped the walk; the
  `MembershipStripped` and `InventoryConflicted` conditions carry the detail.

Twenty-three MCP tools sit on top. They fall into five authorization classes
and the class decides how a call is allowed:

| Class | Tools | How it is decided |
|---|---|---|
| Session control (8) | `list_group_resources`, `list_permissions`, `describe_group`, `request_permission`, `get_request`, `list_requests`, `await_request`, `cancel_request` | The session's own state. No object grant is consulted, which is why a session can ask for scope it does not hold. |
| Resource access (7) | `get_resource`, `list_resources`, `get_events`, `get_logs`, `render_member`, `validate_change`, `list_chart_versions` | The group's live membership and the session's authorizations, AND-ed over namespace, kind, labels, annotations and objects. `list_resources` filters each object through the same decision a single read uses. This is the only class an approval may widen. |
| Operation (3) | `resource_apply`, `resource_delete`, `pod_exec` | An `allow` authorization naming that operation on the target and the `direct` execution mode. The tools exist only in a sandbox session; a readonly session has no write path, and a grain workspace rejects them. Apply returns object identity rather than a manifest, and exec never returns the Pod manifest. |
| Sandbox write (4) | `sandbox_apply`, `sandbox_rollback`, `run_smoke_test`, `destroy_sandbox` | The session's mode has to be `sandbox`, and the write lands in the session's own sandbox namespace. |
| Submit (1) | `propose_change` | A proposal is checked target by target and then handed to a person. |

## How a decision is made

For a resource-access call, all of these have to hold:

1. The session's owner still has RBAC for the object in the member cluster.
2. No `Deny` authorization matches the target.
3. Some `Allow` authorization matches it, where a match means the namespace is in
   the authorization's list, the kind is in its kind list (empty means every
   namespaced kind), its labels and annotations are a subset of the object's, and
   the object is in its object list (empty means every object).

A `Secret` is never readable on this surface, whether or not an authorization
reaches it. A refusal answers 403 with `data.hint.request_permission: true` so
the session can ask for the scope instead of guessing.

An approval only ever widens what a session *reads*. A `PermissionRequest` naming
a write tool is refused; a sandbox write exists only because the session's mode is
`sandbox`.

## Operations and direct execution

An `AgentPermission` can name either the older read tools or actions from the
operation vocabulary: `get`, `list`, `events`, `logs`, `exec`, `apply`,
`delete`, `render`, `validate` and `chart_versions`. Its target can name whole
API groups and kinds (including CRDs), class-wide kinds, label and annotation
selectors, exact objects, or a group of objects, and can exclude kinds or
objects from what it otherwise reaches. An exact object can carry the object's
UID so a delete-and-recreate cycle does not inherit its authorization.

`allow` and `deny` both apply, and a matching `deny` wins. An authorization may
carry a TTL. A manual authorization naming a group applies to every session of
that group; a manual authorization naming a session applies to that session
only. The older `tools` field remains supported and keeps its original
read-only meaning.

`apply`, `delete` and `exec` are direct operations. They require an `allow`
authorization that names the operation on the target and sets `execution:
direct`; the session must also be a sandbox session and carry the matching
tool. Without that explicit mode they are refused, even when the same
authorization names the operation. Exec can be constrained by container name,
command prefix, interactive use and timeout.

`list_resources` is not a class-wide bypass: the platform lists with the
session's member access and passes every object through the same operation
decision a single read uses. `resource_apply` uses server-side apply and answers
the object's identity, not its manifest; `pod_exec` runs a non-interactive
command in one Pod and never returns the Pod manifest.

## Sandbox network policy

Every sandbox namespace gets a `NetworkPolicy` that denies ingress and denies
egress unless the sandbox's `AgentSandboxNetworkPolicy` names a destination.
The default policy allows only cluster DNS; a configured policy can allow DNS,
the resource group's namespace, or explicit CIDR blocks with ports and
protocols. A session-scoped policy wins over a group-scoped one, and an object
that names both a group and a session is rejected. An empty egress list denies
all egress.

The closed default remains in force when no policy object exists. Setting
`allowAllEgress: true` explicitly opens a sandbox's egress; that option is for
an operator who wants the open behaviour and is off by default.

## Authorizations and approval

An authorization that a wider one covers is still enforced; the console shows it
as absorbed, and a request for scope the session already holds is approved
without asking anybody (the approval points at the authorization that covers it).
Removing the wider authorization makes the narrower one matter again, because the
relation is computed from whatever is in force.

Approval thresholds come from the group's environment: `dev` needs nobody,
`staging` one approver, `prod` two. The requester never counts, and one person
approving twice is still one approval. An approval writes the ledger and answers
202; the controller advances the phase, so a caller polls rather than waiting for
the HTTP call to settle.

## Who may see and who may decide

Who can decide a request is derived from the scope it asks for rather than from
the level the console happens to be looking at. Two things together make a caller
able to decide one:

- they hold a binding that makes them the scope's decider — a `tenant-admin` or
  `project-admin` binding on the namespace's tenant or project, or a `reviewer`
  binding on that scope. A reviewer bound at *platform* scope decides the platform's
  queue, which is how the platform binds a person who reviews for every tenant; a
  reviewer bound to one tenant decides only that tenant's requests, because the
  binding is a statement about where, not a licence for every tenant. The reviewer
  is named separately from the administrators because the role carries the request
  queue and nothing else;
- they pass the RBAC boundary of the operation a decision performs — writing the
  request's status. That is the permission a reviewer holds and an unrelated caller
  does not, so it is the one the ledger write needs; the ability to create
  authorizations by hand is a different, wider permission that a reviewer
  deliberately does not carry.

The first condition is what keeps a platform administrator read-only. A platform
administrator holds every verb on every agent object — that is how a break-glass
operator runs the platform at all — so asking RBAC alone would answer "may
decide" everywhere and the approval would collapse back into "whoever can write
anything may approve anything". The decision endpoint re-checks both before
writing the ledger, so holding `permissionrequests/status` update is not by
itself enough to approve.

`GET /permissionrequests` answers that verdict per row instead of refusing the
page, and it does not require a namespace. Each item is
`{request, access, tenant, decidable, why}` where `access` is one of:

| `access` | Who | The console |
|---|---|---|
| `decide` | A caller who may grant the requested scope | Shows 同意 and 驳回 |
| `readonly` | A platform administrator, or the owner of the session that filed it | Shows the row, the tenant and `why`, and no decision buttons |
| — | Everybody else | The row is not in the list at all |

`why` carries the reason a weaker answer was given — which namespace the caller
cannot grant in, or which requested tool an authorization may never carry — so an
administrator who sees a stuck request knows who to route it to without reading
the server log. `GET /permissionrequests/:namespace/:name` answers the same shape,
and the preview sub-resource follows the same rule: reading a request includes
previewing it, because the size of what it asks for is how it gets routed.

## Agent environment

A session may use its resource group's isolated agent environment as a
capability beside its group scope. The tool is `agent_environment`
(`ClassSession`, readonly tier): a session needs it in its allowlist, and the
built-in default tool sets, both AI presets and namespace-grain sessions carry
it. `GET /api/v1/cube/agent/environment` answers where the environment MCP
endpoint is and that the caller connects with the same session token; it never
returns a token or credential of its own. The default endpoint is
`/api/v1/agentenv/mcp/group`, or `AGENTENV_GROUP_MCP_URL` when a deployment
serves the console at another public origin.

The environment is never a group member: it does not appear in group membership,
scope, baseline or audit as a governed object, and its tools run only inside the
isolated runtime, not against production. The environment MCP endpoint
(`kubecube-agentenv`'s `/mcp/group`) verifies the bearer session token against
`GET /api/v1/cube/agent/session`, requires the session to be current and Ready
and to carry the `agent_environment` tool, and maps the session's group UID to
the group's one environment record. A revoked, expired or unready session stops
working on the next call; a session of another group cannot reach this
environment; no platform service credential is given to the caller.
`GET /api/v1/cube/agent/session` answers the authenticated session's scope for
this check and never echoes the token or its id.

A session recorded before `agent_environment` was added to its allowlist does
not carry the tool. Open a new session, or patch the tool into `spec.tools` and
rotate the token: the MCP process authorizes from the tool list copied into the
token at issuance, so patching the object alone leaves the old token refused.

## Asynchronous results

An agent action can outlive one HTTP call, so the answer is a receipt:

```json
{"requestId":"pr-3d91c4a0b7f18e22","kind":"PermissionRequest","phase":"Pending",
 "waitingOn":["reviewer"],"nextAction":"await","retryAfterSeconds":5}
```

`nextAction` is `await` or `done`; an accepted change is `await` until somebody
lands it, because a change nobody landed is not applied. `await_request` is a
bounded long poll (at most 25 seconds) that answers the phase it found; a session
holds at most one wait at a time, and a second one is refused rather than queued.
A request that has settled stays readable after the authorization that produced it
expires.

Retries are safe: the object name is derived from the session, the tool and the
caller's key, so the same key with the same arguments answers the receipt already
recorded, and the same key with different arguments is refused instead of
silently replayed.

## Sandbox

A `sandbox` session gets a namespace in the member cluster, a limit range, a
resource quota (the intersection of the platform default, the group's cap and the
session's cap, key by key) and a network policy that denies by default. The
session turns `Ready` only after a `SubjectAccessReview` proves the owner can
write in that namespace: a session that promised a write it cannot make would
fail later and be harder to explain.

Every write takes one lock object (`kubecube-sandbox-lock`), so two applies cannot
interleave; a change set records `Applying` before anything is written and
`Applied` or `Failed` after, with per-object results. Writes are made as the
owner, not as the platform: the platform's own member credential does not write
workloads.

A member-side admission webhook refuses an agent write outside the session's own
sandbox. It is `failurePolicy: Ignore` with a three-second timeout, so an
unreachable warden cannot stop a cluster.

## AI working environments

A resource group can open a preset-bounded session for an AI work environment
without a person writing a session spec. The human API serves this under
`/api/v1/cube/resourcegroups/:namespace/:name/ai-presets` and
`/api/v1/cube/resourcegroups/:namespace/:name/ai-sessions` (create, get, token,
renew and revoke on the session path), authorized by the
`resourcegroups.ai` item on `resourcegroups/ai`. The item is granted to the
built-in project, tenant and platform administrator roles; it does not grant
`agentsessions.manage`.

Two presets exist. `analyze` opens a readonly session whose tools are the
session and group reads plus render and validation reads; `sandbox` opens a
sandbox session whose tools are every catalogue tool except the direct-operation
class (`resource_apply`, `resource_delete`, `pod_exec`). Neither preset is a
production write path. A namespace-grain workspace has only `analyze` because it
has no sandbox.

The create answer carries the session and its group bounds, never a token. The
token is signed only by the token endpoint once the session is `Ready`, and the
renew endpoint extends the expiry, rotates the token id and signs a new token.
Each token answer rotates the session's token id; the console does not call
these endpoints itself and never displays a token — the onboarding service
writes it into the environment Secret. The session carries a
`kubecube.io/ai-preset` annotation and `kubecube.io/ai-access` label; the latter
is an association marker and not the group membership label.

`ttlSeconds` is bounded by the group's `maxSessionTTL` and the platform's
24-hour ceiling. Passing `-1` asks for no practical limit: the session and its
token still carry an expiry so the verifier and the lifecycle controller can
reason about them, but it is recorded a century away and only an explicit stop,
revoke or group deletion ends it. A group that sets `maxSessionTTL` keeps its
cap, so `-1` is refused for it.

The environment side is `kubecube-agentenv`'s `ai-environments` API. It keeps
one persisted record per group UID, calls these endpoints with the operator's
credential, and creates the environment with the platform service identity in a
dedicated namespace; the session token is written only into the environment
Secret and is injected as the `kubecube` MCP server beside the environment's own
`agentenv` gateway. Environment objects never enter the group's membership,
scope or baseline.

## What is deliberately absent

- No production write. The sandbox write class never reaches a group; a change
  reaches production only when a person lands a `ChangeRequest` through their own
  tooling.
- No `Secret` read, and no authorization that names one.
- No MCP-side approval. Approval is a person acting in the console; the agent
  surface has no tool that decides its own request.
- No chart repository index. `list_chart_versions` answers the versions this
  platform can know - an empty list, the installed components carrying that chart
  name if any, and a note saying the repository is not something the platform
  keeps - rather than inventing versions.
- `render_member` renders one member with proposed values merged in and returns a
  manifest; it never applies it, and it removes the fields a server writes so the
  answer is about intent rather than about one storage of the object.

## Operating it

- The MCP endpoint refuses to start without `-platform-ca`; a session token is
  signed by the platform key (`MCP_TOKEN_SECRET`) and verified locally.
- A malformed or missing credential answers HTTP 401; a tool refusal answers HTTP
  200 with `result.isError`, so a client can tell "you are not who you say" from
  "that was not allowed".
- `MCP_AWAIT_TIMEOUT_SECONDS`, `MCP_RATE_LIMIT_RPS`/`BURST` and the permission
  caps come from the chart's `mcp` values.
- The audit log records each tool call with the session, the group, the tool, the
  decision and the duration; the audit service searches by `sessionUID`,
  `groupUID`, `requestId` and `tool`.
