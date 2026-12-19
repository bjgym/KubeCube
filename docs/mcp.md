# The agent surface

KubeCube exposes a read, propose and human-approved modification surface for AI
sessions, and an MCP endpoint in front of it. This document says what a session
can do, how a decision is made, and which parts of the surface are deliberately
absent.

## What exists

Eight custom resources in the `app.kubecube.io/v1` group:

| Resource | What it is |
|---|---|
| `ResourceGroup` | A named set of workloads in one member cluster. It is the unit a person manages; it stores no authorization of its own. |
| `AgentSession` | One AI session: an owner, a group, a mode, the tools it may use, and (for a sandbox session) the namespace it writes in. |
| `AgentPermission` | An authorization: namespaces, kinds, labels, annotations, objects and tools, with an effect and an optional TTL. |
| `PermissionRequest` | A session asking for scope it does not hold. Approval produces an `AgentPermission`. |
| `ChangeRequest` | A validated change handed to a person to land. The platform applies nothing itself. |
| `ModificationRequest` | One immutable, content-bound, human-approved one-shot modification: one typed operation on one pinned workload, decided by the session owner and, when required, target authorities, and executed once by the final approver. |
| `ModificationApprovalPolicy` | A restrictive standing policy at owner, tenant, project or platform scope: a `Manual` (deny by inaction) or `Reject` default action, an allowed-tool subset and a decision timeout. |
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

Twenty-eight MCP tools sit on top. They fall into seven authorization classes
and the class decides how a call is allowed:

| Class | Tools | How it is decided |
|---|---|---|
| Session control (8) | `list_group_resources`, `list_permissions`, `describe_group`, `request_permission`, `get_request`, `list_requests`, `await_request`, `cancel_request` | The session's own state. No object grant is consulted, which is why a session can ask for scope it does not hold. |
| Session capability (1) | `agent_environment` | The session's allowlist; the environment endpoint verifies this session's token and the same tool. The environment is never a group member and never a production resource. |
| Resource access (7) | `get_resource`, `list_resources`, `get_events`, `get_logs`, `render_member`, `validate_change`, `list_chart_versions` | The group's live membership and the session's authorizations, AND-ed over namespace, kind, labels, annotations and objects. `list_resources` filters each object through the same decision a single read uses. This is the only class a `PermissionRequest` approval may widen. |
| Operation (3) | `resource_apply`, `resource_delete`, `pod_exec` | An `allow` authorization naming that operation on the target and the `direct` execution mode. The tools exist only in a sandbox session; a readonly session has no write path, and a grain workspace rejects them. Apply returns object identity rather than a manifest, and exec never returns the Pod manifest. |
| Sandbox write (4) | `sandbox_apply`, `sandbox_rollback`, `run_smoke_test`, `destroy_sandbox` | The session's mode has to be `sandbox`, and the write lands in the session's own sandbox namespace. |
| Submit (1) | `propose_change` | A proposal is checked target by target and then handed to a person. |
| Modification request (4) | `request_scale_workload`, `request_set_container_image`, `request_restart_workload`, `request_delete_workload` | A request-only tool: a sandbox session whose allowlist carries it asks for one typed operation on one target; the call records a `ModificationRequest` and writes nothing. A person decides it, and the final approval executes that one write. The decision uses the session mode, allowlist and applicable policy, not an object authorization; a `PermissionRequest` cannot ask for one. |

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

A `PermissionRequest` approval only ever widens what a session *reads*; it never
grants a write. A `PermissionRequest` naming a write tool is refused, and a
sandbox write exists only because the session's mode is `sandbox`. A
modification request approval is not an authorization: it grants no session
access or write tool, and it executes that request's one recorded change as the
approving human; see [Modification requests](#modification-requests).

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

## Modification requests

A sandbox session holding one of the four request tools can ask a person to make
one atomic change to one workload. The call writes nothing and grants
nothing: it records an immutable `ModificationRequest`, and a person decides it.
The approval that reaches the required quorum performs the single write once, as
that same person. The request tools are the whole modification family;
`validate_change` and `list_chart_versions` remain resource-access tools, and the
direct operations are unchanged.

A `ModificationRequest` is not an authorization and does not use the
`PermissionRequest` ledger or thresholds
(see [Authorizations and approval](#authorizations-and-approval)); its approval
widens no read scope and produces no grant.

The catalogue is closed, and every request names one target object in the session
group's cluster and tenancy boundary:

| Tool | Target kinds | Typed arguments | The change |
|---|---|---|---|
| `request_scale_workload` | `Deployment`, `StatefulSet` | `replicas` (0 to 10000) | set `spec.replicas` |
| `request_set_container_image` | `Deployment`, `StatefulSet`, `DaemonSet` | `container`, `image` | replace one existing container's image |
| `request_restart_workload` | `Deployment`, `StatefulSet`, `DaemonSet` | none | set the Pod-template annotation `kubecube.io/modification-request` to the request name |
| `request_delete_workload` | `Deployment`, `StatefulSet`, `DaemonSet` | none | delete the target object |

Every target must be `apps/v1`. A tenant-owned group namespace may target another
project in the same tenant but not another tenant; a platform-owned group
namespace may target only platform-owned namespaces; the target is always in the
group's cluster. There is no arbitrary YAML, manifest, patch or script argument,
and no multi-target request.

The agent-facing route is
`POST /api/v1/cube/agent/modification-requests/<action>`, where `<action>` is
`scale`, `set-container-image`, `restart` or `delete`. The body carries
`namespace`, `apiVersion`, `kind`, `name`, the tool's typed arguments, `reason`,
`idempotencyKey` and an optional `requestedTimeout`; unknown fields are refused.
`reason` is the agent's untrusted account of why the change is wanted, never the
decision basis.

On submission the platform requires a `Ready` sandbox session that carries the
tool, reads the target in the member cluster, pins its UID and resourceVersion,
and computes the immutable request digest and arguments digest. From the live
object it renders the preview that is the decision basis: a summary, the
field-level before/after changes where the operation has them, and expected
impact. It may also store one read-only technical snapshot in a ConfigMap named
`<request>-tech` in the session namespace, holding normalized `before` YAML, the
resulting `after` YAML (omitted for a delete) and a unified diff, with
server-managed metadata and status removed and no Secret content; a snapshot
whose evidence exceeds 256 KiB is omitted. The snapshot is supplementary review
evidence and is never execution input: execution rebuilds the write from the
typed operation and pinned target. The agent receives the receipt only, never the
snapshot or target content.

The request name, `mr-...`, is derived from the session UID and the
`idempotencyKey`. A retry with the same key and the same arguments answers the
recorded request's receipt; the same key with different arguments is refused.
The spec and the pinned target never change; a changed request is a new
submission.

Unless a `Reject` policy has already recorded it rejected, decisions run in two
stages.

- Owner consent comes first. While the request is `PendingUser`, only the session
  owner may consent (approve) or reject it, and an authority approval before
  consent is refused. An owner rejection is terminal (`Rejected`). An owner
  approval records the consent and counts as one authority approval only when
  the owner holds live member RBAC for the exact operation on the target
  namespace; otherwise the request moves to `PendingAuthority` with escalation
  reason `InsufficientAuthority`. When the owner's live-RBAC consent counts but
  does not yet reach the quorum, the escalation reason is `QuorumNotMet`.
- Authority approval follows. While the request is `PendingAuthority`, an
  eligible target authority may approve or reject it. An eligible authority is a
  tenant administrator governing the target's tenant, a project administrator
  governing the target's project, or a platform administrator for a
  platform-owned target only, and they must hold live member RBAC for the exact
  operation. The environment derived for the target namespace (namespace, then
  project, then cluster, defaulting to prod) sets the quorum: one approval in
  dev and staging, two in prod. An owner consent that counts fills one place;
  otherwise all places are filled by distinct eligible authorities. Approvals are
  distinct people: one person cannot approve twice, and a reviewer binding
  carries no modification decision right. Platform administrators can read other
  users' tenant-targeted requests but cannot decide them. The approval that
  reaches the quorum is final.

The final approval first claims `Executing` with one execution attempt in the
same status update that completes the quorum. In the same call the platform
performs the single member API call as that same approver through Kubernetes
impersonation, with no agent session group: a non-delete operation is one JSON
patch that tests the pinned UID, resourceVersion and old field values, and a
delete is one conditional delete with UID and resourceVersion preconditions. If
the target's UID or resourceVersion no longer matches, or the approver no longer
holds live modification RBAC, the attempt ends `Failed` without writing. There
is no approve-now/execute-later mode and no execute or land endpoint.

The execution attempt ends `Applied`, `Failed` or `Unknown`. `Applied` records
that the member API accepted the one write, not that a rollout, Pod replacement
or dependent cleanup completed. `Failed` records a definite failure: a member
refusal, or a guard such as a moved target or lost RBAC. `Unknown` records an
outcome that cannot be determined, including a member call whose result is
unavailable and an `Executing` claim whose lease expires before a result is
written (the controller moves it to `Unknown`). No automatic retry runs: a
failed or unknown attempt requires a fresh request.

Every request has an absolute decision deadline: 15 minutes after creation by
default. A policy `decisionTimeout` (allowed between 1 minute and 24 hours) and a
submission's `requestedTimeout` can shorten that window but never extend it; the
shortest applicable bound wins. While a request is `PendingUser` or
`PendingAuthority`, the controller moves it to `TimedOut` when the deadline
passes, and a decision arriving after the deadline records no decision. Once the
request is `Executing` or terminal it no longer times out. `Rejected`,
`TimedOut`, `Cancelled`, `Applied`, `Failed` and `Unknown` are terminal. Only a
pending request can be cancelled: the owner may cancel it, and once it is
`PendingAuthority` an eligible authority who has not approved may cancel it too.

A `ModificationApprovalPolicy` is a restrictive standing policy stored in the
platform's system namespace and applied by scope: `owner` (one user), `tenant`,
`project` or `platform`. An `owner` policy applies to requests from that session
owner, a `tenant` or `project` policy to targets in that tenant or project, and a
`platform` policy to every request. An applicable policy may set
`defaultAction` to `Manual` (the default: a person decides, and no decision
before the deadline ends `TimedOut`) or `Reject` (for an allowed tool, the
recorded request is already rejected by that policy, with the rejecting policy
and reason stored on it); narrow `allowedTools` to a subset of the four request
tools (an empty list adds no restriction, and several policies intersect); and
shorten `decisionTimeout`. Policies only narrow: a `Reject` wins over `Manual`,
allowed tools intersect, the shortest timeout wins, and no applicable policy can
widen tools or time. A tool excluded by `allowedTools` is refused at submission
before any request is recorded.

Policy management is the human API under
`/api/v1/cube/modificationapprovalpolicies`: `GET` lists the policies the caller
may manage, `POST` creates one, `PUT /:name` updates it and `DELETE /:name`
removes it. A caller may manage an `owner` policy only when it names them, a
`tenant` or `project` policy only with the matching tenant or project
administrator binding, and a `platform` policy only as a platform administrator.
Any other scope or identity is refused. Creating a second policy for the same
scope identity conflicts, and a policy's scope and scope identity cannot change
on update.

The human request API is under `/api/v1/cube/modificationrequests`: `GET` lists
the requests the caller may see (with optional `namespace` and `phase` filters),
`GET /api/v1/cube/modificationrequests/:namespace/:name` returns a server-derived
view carrying the request and the caller's `access`, `decidable`, `why`,
`remainingApprovals`, `willExecute`, `canCancel` and `actions`, and `POST`
endpoints at the same request path under `/consent`, `/approve`, `/reject` and
`/cancel` record the decisions described above. The browser does not recompute
authority; `actions` decides which controls it shows. There is no endpoint to
delete a request or to execute an approved one.

`GET /api/v1/cube/modificationrequests/:namespace/:name/technical` returns the
stored before/after YAML and diff from the snapshot, with the request identity,
pinned target and read-only note; it never re-reads the target. It requires the
same relation as the request detail and live read RBAC on the target kind in the
target namespace, and contains no Secret content. A request whose snapshot was
omitted, is missing or fails the stored binding check answers 409.

In the console the modification queue and policy pane live under the approval
centre at `/control/agent?tab=approvals&approval=modification` (and
`...&approval=policy`); a session owner reaches their own queue and owner policy
there, while tenant, project and platform administrators reach the queue for
their scopes. The same queue serves both the owner and authority roles: the
server-derived relation filters the rows and decides each row's actions. The
deep link for one request is
`/control/agent?tab=approvals&approval=modification&request=<url-escaped namespace/name>`.
The detail card leads with the typed preview and the server-derived reason; the
technical YAML and diff sit behind a collapsed disclosure. A reviewer-only
account sees only the permission queue.

A submission answers 202 with a receipt. Its `kind` is `ModificationRequest`, its
`requestId` is the `mr-...` name, and its `waitingOn`, `nextAction`,
`expiresAt` and `links.console` follow [Asynchronous results](#asynchronous-results).
`await_request` is the bounded wait; `cancel_request` withdraws a pending
request; a terminal record stays readable and is never retried.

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

Approval thresholds for a `PermissionRequest` come from the group's environment:
`dev` needs nobody, `staging` one approver, `prod` two. The requester never
counts, and one person approving twice is still one approval. An approval writes
the ledger and answers 202; the controller advances the phase, so a caller polls
rather than waiting for the HTTP call to settle.

A `ModificationRequest` is not an authorization and does not use this ledger or
these thresholds; its two-stage decision is described under
[Modification requests](#modification-requests).

## Who may see and who may decide

This section covers `PermissionRequest`. A `ModificationRequest` uses its own
derived visibility and authority rule, described under
[Modification requests](#modification-requests): the session owner sees their
own request; eligible target administrators (tenant or project administrators
governing the target's scope, and platform administrators only for
platform-owned targets) see and decide; platform administrators stay read-only
for other users' tenant-targeted requests; and a reviewer has no modification
decision right.

Who can decide a `PermissionRequest` is derived from the scope it asks for rather
than from the level the console happens to be looking at. Two things together
make a caller able to decide one:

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

`GET /api/v1/cube/permissionrequests` answers that verdict per row instead of
refusing the page, and it does not require a namespace. Each item is
`{request, access, tenant, decidable, why}` where `access` is one of:

| `access` | Who | The console |
|---|---|---|
| `decide` | A caller who may grant the requested scope | Shows 同意 and 驳回 |
| `readonly` | A platform administrator, or the owner of the session that filed it | Shows the row, the tenant and `why`, and no decision buttons |
| — | Everybody else | The row is not in the list at all |

`why` carries the reason a weaker answer was given — which namespace the caller
cannot grant in, or which requested tool an authorization may never carry — so an
administrator who sees a stuck request knows who to route it to without reading
the server log. `GET /api/v1/cube/permissionrequests/:namespace/:name` answers the
same shape, and
`GET /api/v1/cube/permissionrequests/:namespace/:name/resolved` (the preview
sub-resource) follows the same rule: reading a request includes previewing it,
because the size of what it asks for is how it gets routed.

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

A modification request uses the same receipt shape. `kind` is
`ModificationRequest` and `requestId` is the `mr-...` name. Its `phase` is
`PendingUser`, `PendingAuthority`, `Executing`, `Applied`, `Failed`, `Unknown`,
`TimedOut`, `Rejected` or `Cancelled` (`Pending` before its initial status is
written). While it is open, `waitingOn` names `owner`, `authority` or
`execution`, `nextAction` is `await` and `retryAfterSeconds` is 5; a terminal
phase has `nextAction` `done` and no retry hint. `expiresAt` is the recorded
decision deadline, and `links.console` is
`/control/agent?tab=approvals&approval=modification&request=<url-escaped namespace/name>`.

Retries are safe: the object name is derived from the request kind, the session
and the caller's key, so the same key with the same arguments answers the receipt
already recorded, and the same key with different arguments is refused instead of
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

Two presets exist. In a cluster-grain workspace, `analyze` opens a readonly
session whose tools are session control, the resource-access tools other than
`validate_change`, and `agent_environment`; `sandbox` opens a sandbox session
whose tools are every catalogue tool except the direct-operation class
(`resource_apply`, `resource_delete`, `pod_exec`). Neither preset lets the
session write production itself; the `sandbox` preset carries the four
modification request tools, which record a request for a person to approve and
execute. A namespace-grain workspace has only `analyze`, carrying the grain's
own readonly tool set, because it has no sandbox.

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

- No agent-credential production write and no write grant from a modification
  approval. The sandbox write class never reaches a group, and a modification
  approval creates no authorization, token, tool or execution mode and cannot be
  saved for a later write. The only production write that goes through an approval
  is one human-approved, content-bound, one-shot `ModificationRequest`, executed
  once as the final approver. Direct operations remain a separate, pre-authorized
  path (a manual `AgentPermission` naming the operation with `execution: direct`),
  and a `ChangeRequest` reaches production only when a person lands it through
  their own tooling.
- No arbitrary, multi-target, scheduled or automatic modification. The request
  catalogue is four typed operations on one target: there is no arbitrary write
  tool, generic manifest apply, arbitrary patch, script, multi-target
  transaction, cross-cluster or cross-tenant request, approve-now/execute-later
  path or automatic retry. `Applied` records Kubernetes acceptance, not rollout
  completion.
- No `Secret` read, and no authorization that names one.
- No MCP-side approval. Approval is a person acting through the human API (the
  console); the agent surface has no tool that decides, approves or executes a
  modification request.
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
- `AgentTool.Call` records the session and group UIDs, the owner, session and
  group names, the route-accurate tool, the matched permission UID and grant when
  an authorization answered, the target identity (including UID and
  resourceVersion where known), the argument digest, the result digest, the
  decision, the result, the duration and a short refusal reason. Raw request and
  response bodies are not recorded, and no Secret content enters the record.
- A modification request is audited through its lifecycle: creation, owner
  consent, authority approval, rejection, cancellation, execution, deadline
  timeout and execution-claim expiry, plus refused decisions and read-side
  denials. A decision record carries the actor, ledger order, digest, remaining
  quorum and escalation; a record names the applicable policy identities and,
  for a policy rejection, the rejecting policy and reason; an execution record
  carries the attempt UID, executor, outcome and member request UID. Policy
  create, update and delete record the actor, scope, identity when known and
  spec; an RBAC-refused policy attempt is recorded too.
- The tool-call and modification events carry `sessionUID`, `groupUID`,
  `permissionUID` (when a permission decision ran), `requestId`, `tool`,
  `decision`, `argsHash` and `result`, and the CSV export includes all eight
  fields. `GET /api/v1/cube/audit` filters by `sessionUID`, `groupUID`,
  `requestId` and `tool`.
