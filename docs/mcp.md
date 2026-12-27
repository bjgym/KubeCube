# The agent surface

KubeCube exposes a read, propose and human-authorized modification surface for AI
sessions, and an MCP endpoint in front of it. This document says what a session
can do, how a decision is made, and which parts of the surface are deliberately
absent.

## What exists

Nine custom resources in the `app.kubecube.io/v1` group:

| Resource | What it is |
|---|---|
| `ResourceGroup` | A named set of existing resources in one member namespace (environment anchors, Kubernetes resources and custom resources), plus the scope and template policy that bounds them. It is the unit a person manages. |
| `AgentEnvironment` | The environment's structural anchor, one per environment, carrying its template names. It is one object a person can declare into a group alongside ordinary Kubernetes and custom resources; environment runtime resources join through its ownerReferences. |
| `AgentSession` | One AI session: an owner, a group, a mode, the tools it may use, an optional embedded modification-approval policy (`spec.modificationApproval`), and (for a sandbox session) the namespace it writes in. |
| `AgentPermission` | An authorization: namespaces, kinds, labels, annotations, objects and tools, with an effect and an optional TTL. |
| `PermissionRequest` | A session asking for scope it does not hold. Approval produces an `AgentPermission`. |
| `ChangeRequest` | A validated change handed to a person to land. The platform applies nothing itself. |
| `ModificationRequest` | One immutable, content-bound, human-authorized one-shot modification: one typed operation on one pinned workload, normally decided by the session owner and, when required, target authorities, or pre-approved by the session's embedded policy for a group member and tool, and executed once by the final approver or the session owner. |
| `ModificationApprovalPolicy` | An administrator guardrail at `tenant`, `project` or `platform` scope: a `Manual` or `Reject` default action, an allowed-tool subset and a decision timeout. Guardrails only restrict and cannot configure default-approved members; a session's policy is embedded on its `AgentSession`, not a standalone object. |
| `AgentSandboxNetworkPolicy` | The egress reach allowed to a group's or one session's sandboxes; ingress and egress are denied by default. |

A group's usability is stated as a `Ready` condition, not as its phase word.
A `Pending` phase does not move on its own: a group holds whatever people
declare into it, so the ready condition is what a caller reads —

- `Ready=True` (`MembersDeclared`): the declared members (environment anchors
  or ordinary Kubernetes/custom resources) and their owner-reference closures
  are the group's reach.
- `Ready=False, NoMembers`: no object is labelled with the group's UID yet.
  Reads reach nothing; the fix is a person declaring a member, not waiting.
- `Ready=False, InventoryDegraded`: the inventory is untrustworthy — a member
  lost its label or another group's member stopped the walk; the
  `MembershipStripped` and `InventoryConflicted` conditions carry the detail.

The core resource tools use the authorization classes below. Environment and gateway tools have additional checks described under [Agent environment](#agent-environment).

| Class | Tools | How it is decided |
|---|---|---|
| Session control (8) | `list_group_resources`, `list_permissions`, `describe_group`, `request_permission`, `get_request`, `list_requests`, `await_request`, `cancel_request` | The session's own state. No object grant is consulted, which is why a session can ask for scope it does not hold. |
| Session capability (1) | `agent_environment` | The session's allowlist; the environment endpoint verifies this session's token and the same tool. The environment's composite record is not a group member (its anchor joins a group only when a person binds it) and it is not a production resource. |
| Resource access (7) | `get_resource`, `list_resources`, `get_events`, `get_logs`, `render_member`, `validate_change`, `list_chart_versions` | The group's live membership and the session's authorizations, AND-ed over namespace, kind, labels, annotations and objects. `list_resources` filters each object through the same decision a single read uses. This is the only class a `PermissionRequest` approval may widen. |
| Operation (3) | `resource_apply`, `resource_delete`, `pod_exec` | An `allow` authorization naming that operation on the target and the `direct` execution mode. The tools exist only in a sandbox session; a readonly session has no write path, and a grain workspace rejects them. Apply returns object identity rather than a manifest, and exec never returns the Pod manifest. |
| Sandbox write (4) | `sandbox_apply`, `sandbox_rollback`, `run_smoke_test`, `destroy_sandbox` | The session's mode has to be `sandbox`, the write lands in the session's own sandbox namespace, and the group's kind policy bounds the manifest kinds. |
| Submit (1) | `propose_change` | A proposal is checked target by target and then handed to a person. |
| Modification request (4) | `request_scale_workload`, `request_set_container_image`, `request_restart_workload`, `request_delete_workload` | A request-only tool: a sandbox session whose allowlist carries it asks for one typed operation on one target; the call records a `ModificationRequest` and normally writes nothing. Normally the session owner consents and target authorities approve; a request matching the session's embedded policy default approval for that group member and tool instead executes once immediately as the owner. The decision uses the session mode, allowlist, applicable policies and the group's kind policy, not an object authorization; a `PermissionRequest` cannot ask for one. |

## Session lifetime

Omit `spec.ttl` on creation to use the platform default (normally two hours).
A positive duration such as `30m` or `8h` is limited to 24 hours and any
shorter resource group limit. To keep a tenant, project or uncapped resource
group session until you revoke it, set `spec.ttl` to `"0s"`. A group with a
positive `spec.agent.maxSessionTTL` rejects permanent sessions.

Permanent sessions use the same 100-year expiry as unlimited AI access so
that every token still has a signed deadline. When switching a live session
to permanent, wait for the `Permanent` condition to become true, then issue a
new token and update the client. Existing tokens retain their original
deadlines. Revoked and expired sessions require a rebuild.

Set `spec.ttl` to `null` on edit or rebuild to return to the platform default.
Omitting it keeps the previous choice. The sandbox has a separate, positive
`spec.sandbox.ttl` of at most 24 hours. If omitted, a new sandbox follows the
finite session deadline or uses the platform default for a permanent session.
Extending a session does not extend a running sandbox.

## Diagnose and follow up on a tool call

`tools/list` shows the session's permitted subset. To diagnose one absent
tool, use the same request with optional metadata.

```json
{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"kubecube.io/diagnoseTool":"resource_apply"}}}
```

Read `result._meta["kubecube.io/diagnosis"]` for the first blocking session
rule. `kubecube.io/helmTools` lists the Helm subset. A positive result
still requires the target and live grant checks. Direct apply, delete and
exec each require selection in the session, an allowed scope and capability,
and a matching direct execution grant. Request tools submit changes under
the approval policy. A 401 means reconnect with a new session token. For a
403 check the selected tools, target and grants. On 429 honor the returned
`retryAfterSeconds`, release duplicate waits and preserve the idempotency
key on retry.

Read the original JSON from `result.content[0].text`. Where a follow-up is
available, `result._meta["kubecube.io/guide"]` and the second text block
contain a short summary, details and permitted next calls. Review arguments
before sending them. Follow-ups never run automatically.

- For a pending group read the Ready reason. `NoMembers` calls for the
  owner to add a member. `InventoryDegraded` calls for checking stripped
  ownership labels and conflicts with another group.
- Use `get_resource` for a Pod to obtain container-specific log calls.
  The returned line count can be lower than the requested tail limit.
  Pass the manifests array from `render_member` to `validate_change`.
  Read violations and dry-run errors even when the tool call succeeded.
- Keep the `name` from `sandbox_apply` as the `changeSet` argument for
  `sandbox_rollback`. A smoke test returns a different `requestId`. Pass it
  as `id` to `get_request` or `await_request` until `nextAction` is `done`.
  Permission and modification requests use that same lookup. If no lookup
  tool was granted, share the ID with the issuer via the session or approval
  console. This server cannot widen an existing session.
- `destroy_sandbox` ends the selected session and permanently discards
  unsaved sandbox work. Review the session name, UID and sandbox UID in
  the tool description. Export any work to retain. After explicit user
  confirmation supply `confirmSessionUID` with the matching UID. Omitting
  confirmation, sending a different UID or setting `cancel: true` stops the
  operation before the platform is called.
- `propose_change` provides examples for all four sources in the input
  schema. Replace placeholders with actual targets and observed evidence.
  Approval of a proposal still requires execution and a recorded outcome.
  By contrast, a typed workload modification may execute immediately under
  the session policy. Check `phase`, `target`, `approvalMode` and the recorded
  `executor`. An absent executor means the receipt carries no execution
  identity. For `Unknown` inspect the audit trail before retrying.
- Match Helm preview and diff by release, live `baseRevision` and plan
  digest. Check both changed objects and hooks. Bound values remain
  redacted. A rollback request carries a separate target revision. A
  submitted change is pending until the executor confirms application.
  New installs require a controlled chart source which this platform
  currently lacks, even if the tool is selected.

## How a decision is made

For a resource-access call, all of these have to hold:

1. The session's owner still has RBAC for the object in the member cluster.
2. The group's `scope.allowedKinds`/`scope.deniedKinds` admits the object's kind.
   The same policy bounds sandbox writes and modification requests, and an
   environment anchor is structural and exempt.
3. No `Deny` authorization matches the target.
4. Some `Allow` authorization matches it, where a match means the namespace is in
   the authorization's list, the kind is in its kind list (empty means every
   namespaced kind), its labels and annotations are a subset of the object's, and
   the object is in its object list (empty means every object).

A `Secret` is never readable on this surface, whether or not an authorization
reaches it. A refusal answers 403 with `data.hint.request_permission: true` so
the session can ask for the scope instead of guessing.

A `PermissionRequest` approval only ever widens what a session *reads*; it never
grants a write. A `PermissionRequest` naming a write tool is refused, and a
sandbox write exists only because the session's mode is `sandbox`. Neither a
per-request modification approval nor a session's embedded default approval is
an authorization: they grant no session access or write tool, and they execute
that request's one recorded change as the approving human or the default-approved
session owner; see [Modification requests](#modification-requests).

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

A sandbox session holding one of the four request tools can ask to make one
atomic change to one workload. The call records an immutable
`ModificationRequest` and grants nothing. Normally a person decides it, and the
approval that reaches the required quorum performs the single write once as that
same person; when the requesting session's embedded policy
(`AgentSession.spec.modificationApproval`) has pre-approved the target's group
membership and tool, the request is created `Executing` and executes once as
the owner before the submission returns. The request tools are the whole
modification family; `validate_change` and `list_chart_versions` remain
resource-access tools, and the direct operations are unchanged.

A `ModificationRequest` is not an authorization and does not use the
`PermissionRequest` ledger or thresholds
(see [Authorizations and approval](#authorizations-and-approval)); its approval
widens no read scope and produces no grant. A default approval is likewise a
bounded authorization by the session owner carried by that session for one named
group member and tool, not a permission granted to the AI or a standalone
policy object.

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
tool, resolves the applicable policies, reads the target in the member cluster,
pins its UID and resourceVersion, and computes the immutable request digest and
arguments digest. An applicable `allowedTools` restriction that excludes the
tool refuses the submission before any request exists. From the live object it
renders the preview that is the decision basis: a summary, the field-level
before/after changes where the operation has them, and expected impact. It may
also store one read-only technical snapshot in a ConfigMap named `<request>-tech`
in the session namespace, holding normalized `before` YAML, the resulting
`after` YAML (omitted for a delete) and a unified diff, with server-managed
metadata and status removed and no Secret content; a snapshot whose evidence
exceeds 256 KiB is omitted. The snapshot is supplementary review evidence and is
never execution input: execution rebuilds the write from the typed operation and
pinned target. The agent receives the receipt only, never the snapshot or target
content.

After pinning the target, the group's kind policy must admit the target kind; a
kind it excludes is refused at submission and checked again when an approved
request executes. The platform then checks the requesting session's embedded
`spec.modificationApproval.defaultApprovedMembers`. That policy is this session's
own field, its grant must name this tool and target identity, and the target's
UID must equal the stored UID. The target must still be a member of the
session's group — a declared member (an environment anchor or an ordinary
Kubernetes/custom resource) or an object its ownerReferences reach — and the
owner must still hold live member RBAC for the exact operation. When these hold and no guardrail rejects the request or disallows the
tool, the request starts `Executing` with its single execution claim and owner
executor; the submission performs the write once and records `Applied`, `Failed`
or `Unknown`. A stale UID, lost group membership or lost owner RBAC for a
matched entry is refused (409/403) before a request exists and is not downgraded
to normal approval. A different member, tool or target, or no grant, takes the
normal human path. `status.policies` records the session reference first when
the embedded policy applies, then each applicable guardrail. A default approval
names the requesting session itself as its `policy` reference, and admission
refuses one that names a different object or is absent from `status.policies`.

The request name, `mr-...`, is derived from the session UID and the
`idempotencyKey`. A retry with the same key and the same arguments answers the
recorded request's receipt; the same key with different arguments is refused.
The spec and the pinned target never change; a changed request is a new
submission. A replayed default-approved submission returns its recorded receipt
and never executes the write again.

Unless an applicable `Reject` policy has already recorded it rejected, a request
either matches the session's embedded default approval for a group member
and tool or runs in two stages.

**Embedded session-policy default approval.** The requesting session's own
`spec.modificationApproval` is the only policy that can pre-approve. It may set
the session's default action, decision timeout and allowed request tools, and
list `defaultApprovedMembers`: up to 32 group members (`Deployment`,
`StatefulSet` or `DaemonSet`), each named by cluster, namespace, kind, name and
object UID with one or more request-only tools. A `DaemonSet` member cannot be
granted `request_scale_workload`; a member's tools must be within the policy's
`allowedTools` when that list is set; entries cannot repeat; and a session
policy with `defaultAction: Reject` cannot list default-approved members. The
backend resolves a missing member UID from the live target, checks that it is a
group member (a declared environment anchor or ordinary Kubernetes/custom
resource, or an object its ownerReferences reach) and checks the owner's live
member RBAC for every granted tool. The embedded policy is part of the session: create may configure it, the
session policy endpoint replaces or clears it, clone copies it, a terminal
same-name rebuild inherits it by default unless explicitly changed or cleared,
revoke leaves it inert on the retained record, and deleting the session object
removes it. There is no standalone session-policy object.

A matching request skips owner consent and authority approval, including in
`prod` where the normal quorum is two. The standing approval is still the session
owner's: the one typed write is executed once as that owner, with the target UID,
live group membership and owner live RBAC checked at submission and again at
execution. `status.defaultApproval` records the session reference as its
`policy`, the tool, owner, time and digest; there is no consent, approval ledger
or escalation. Applicable guardrails still win: a `Reject` policy records a
policy rejection and an excluded tool is refused at submission. An unmatched
request stays on the normal path.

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

On the normal path the final approval first claims `Executing` with one execution
attempt in the same status update that completes the quorum. In the same call
the platform performs the single member API call as that same approver through
Kubernetes impersonation, with no agent session group: a non-delete operation is
one JSON patch that tests the pinned UID, resourceVersion and old field values,
and a delete is one conditional delete with UID and resourceVersion
preconditions. On the default-approved path the request already starts with that
claim and the submission performs the same call as the session owner. If the
target's UID or resourceVersion no longer matches, or the executor no longer
holds live modification RBAC (and, for a default-approved request, the target is
no longer a group member), the attempt ends `Failed` without writing.
There is no approve-now/execute-later mode and no execute or land endpoint.

The execution attempt ends `Applied`, `Failed` or `Unknown`. `Applied` records
that the member API accepted the one write, not that a rollout, Pod replacement
or dependent cleanup completed. `Failed` records a definite failure: a member
refusal, or a guard such as a moved target or lost RBAC. `Unknown` records an
outcome that cannot be determined, including a member call whose result is
unavailable and an `Executing` claim whose lease expires before a result is
written (the controller moves it to `Unknown`). No automatic retry runs: a
failed or unknown attempt requires a fresh request.

Every request has an absolute decision deadline: 15 minutes after creation by
default. A policy `decisionTimeout` (accepted between 1 minute and 24 hours) and
a submission's `requestedTimeout` can shorten that window but never extend the
15-minute default; the shortest applicable bound wins. While a request is
`PendingUser` or `PendingAuthority`, the controller moves it to `TimedOut` when
the deadline passes, and a decision arriving after the deadline records no
decision. A default-approved request does not wait for the deadline: it starts
`Executing` and is not timed out. Once the request is `Executing` or terminal it
no longer times out. `Rejected`, `TimedOut`, `Cancelled`, `Applied`, `Failed`
and `Unknown` are terminal. Only a pending request can be cancelled: the owner
may cancel it, and once it is `PendingAuthority` an eligible authority who has
not approved may cancel it too. A default-approved request is never pending, so
no human consent, approval, rejection or cancellation action applies to it.

A session's policy is embedded in `AgentSession.spec.modificationApproval`
(`SessionModificationApproval`): `defaultAction` (`Manual` or `Reject`),
`decisionTimeout`, `allowedTools` and `defaultApprovedMembers`. It is not a
`ModificationApprovalPolicy` object. Creating a session may configure it through
`POST /api/v1/cube/resourcegroups/:namespace/:name/sessions` (optional
`spec.modificationApproval`), and
`PUT /api/v1/cube/agentsessions/:namespace/:name/modification-approval` replaces
or clears it for that session's owner with body `{"spec": <policy>}`; an
absent, null or `{}` spec, or an empty/default-only policy, clears it, and only
the session's owner may call it
(a grain workspace refuses it). A normal create that omits the field stores no
policy. Create and rebuild answer 202 with `{"session": session}`, and a
successful policy write answers 200 with the updated session. Revoking keeps
the policy inert on the retained terminal session; deleting the session object
removes it (the human `DELETE` route only revokes and retains the record). The
owner may also replace or clear a terminal session's policy; it stays inert
there unless inherited by a later rebuild. The policy travels with the session:
a clone creates a new-name session with an
explicit copy of the source policy (source retained), and a rebuild of a
terminal same-name session (`"recreate": true` at the top level of the create
body) deletes the old record, creates a new session with a new UID and
inherits the old policy unless the create body supplies another or explicitly
clears it. The console always sends its selected policy (including `{}` after a
clear), so a retry cannot accidentally inherit. Copying copies configuration
only: members and owner RBAC are revalidated for the receiving session and
owner.

The embedded policy may list at most 32 `defaultApprovedMembers`: group members
(`Deployment`, `StatefulSet` or `DaemonSet`), each named by cluster,
namespace, kind, name and UID with one or more request-only tools. A `DaemonSet`
cannot use `request_scale_workload`; member tools must be in the policy's
`allowedTools` when that list is set; entries cannot repeat; and a policy with
`defaultAction: Reject` cannot list default-approved members. The API resolves a
missing cluster/UID from the live group member, checks the session group's
cluster, that the target is a member of the group and the owner's live member
RBAC for each tool. Static shape is also checked by the `AgentSession` webhook; the update
webhook keeps owner, group UID and mode immutable while allowing the policy to
change. The stale UID, membership and RBAC rules for a matched grant are
described under [Modification requests](#modification-requests). The rebuild
deletes the old terminal `AgentSession` CR and gives the replacement a new UID;
its audit events, `ModificationRequest` records, grants and the
`AgentSession.Rebuild` event (which records the previous UID and phase) remain,
but the old session object itself is gone. Clone is the non-destructive path
and retains the old record. Deletion must precede creation because the name
cannot be reused while the old finalizer holds it. Cleanup can time out after
deletion is requested, and replacement creation can fail after the old record
is gone; either way the rebuild is refused and must be retried.

`ModificationApprovalPolicy` objects are administrator guardrails only:
`scope: tenant`, `project` or `platform`, with `defaultAction`,
`decisionTimeout` and `allowedTools`. A tenant or project guardrail names its
tenant or project; a platform guardrail names none. `scope: session`, `owner`,
`sessionRef` and `defaultApprovedMembers` are removed and rejected (400); the
list returns only guardrails the caller may manage through
`/api/v1/cube/modificationapprovalpolicies`. Guardrail names remain deterministic
from scope and scope identity; scope and identity are immutable and a second
policy for the same scope conflicts. Guardrails only narrow: they cannot list
default-approved members, and `Reject` in any guardrail wins over a session's
default approval.

For any applicable policy, `Manual` (the default) means a person must act before
the deadline and no decision means `TimedOut`; `Reject` records the new request
already `Rejected` with the rejecting policy and reason. An `allowedTools` list
narrows the four request tools; an empty list adds no restriction, several lists
intersect, and a tool excluded by the intersection is refused at submission
before any record exists. Policies combine conservatively: `Reject` wins, the
shortest timeout wins, and only an embedded session policy's explicit
default-approved members are permissive. Policies are resolved when a request's
initial status is written: adding, changing or clearing a policy, or replacing
the session, affects later submissions only, and a completed pending request is
not retroactively default-approved. A record left without initial status by a
crashed initializer resolves the then-current policy; a recovered
default-approved request executes at most once.

The human request API is under `/api/v1/cube/modificationrequests`: `GET` lists
the requests the caller may see (with optional `namespace` and `phase` filters),
`GET /api/v1/cube/modificationrequests/:namespace/:name` returns a server-derived
view carrying the request and the caller's `access`, `decidable`, `why`,
`remainingApprovals`, `willExecute`, `canCancel` and `actions`, and `POST`
endpoints at the same request path under `/consent`, `/approve`, `/reject` and
`/cancel` record the decisions described above. The browser does not recompute
authority; `actions` decides which controls it shows. A default-approved request
reports `remainingApprovals` 0, no actions and `decidable` and `canCancel` false;
its `status.defaultApproval` names the requesting session as the policy
reference, the tool, owner/executor and time. The human decision endpoints
accept only pending requests, so a default-approved
request cannot be consented, approved, rejected or cancelled. There is no
endpoint to delete a request or to execute an approved one.

`GET /api/v1/cube/modificationrequests/:namespace/:name/technical` returns the
stored before/after YAML and diff from the snapshot, with the request identity,
pinned target and read-only note; it never re-reads the target. It requires the
same relation as the request detail and live read RBAC on the target kind in the
target namespace, and contains no Secret content. A request whose snapshot was
omitted, is missing or fails the stored binding check answers 409.

In the console the modification queue lives under the approval centre at
`/control/agent?tab=approvals&approval=modification`. Policy management is not
inside 审批: the manager-only `策略` tab holds tenant, project and platform
guardrail policies, while each session row in a resource group carries an
`审批策略` action for that session's owner. The action opens a dialog for the
embedded default action, decision timeout, allowed request tools and
default-approved group members with tools; it replaces or clears that
session's policy and explains that matching requests skip human approval and
execute once as the owner under live checks. The action is hidden in
namespace-grain workspaces. The session create dialog can configure the same
policy. `继承策略自` lists the caller's owned sessions in that group, including
recycle-bin records, and copies the chosen policy into an editable draft;
`克隆会话` creates a new-name session with an explicit copy and retains the
source, while `重建会话` on an owned terminal session replaces the same-name
record with a new UID, warns that the old record is deleted and its token
invalid, and preselects the old policy for editing or clearing. Clearing in any
dialog sends an explicit empty policy. A session owner reaches 资源组 and 审批 (their queue and
session configuration, with resource-group and session views remaining
RBAC-gated); tenant, project and platform administrators reach their queues and
the `策略` tab; a reviewer-only account sees only the permission queue.
The modification queue serves the owner and authority roles: the server-derived
relation filters the rows and decides each row's actions. A default-approved
request carries a distinct 默认审批通过 badge with the session policy reference
(namespace/name and session UID), owner/executor and tool; its row and detail
suppress consent, approve, reject and cancel controls and human approval
progress, and show its `Executing` or terminal state. Applicable policies are
labelled as session or administrator guardrail references (`status.policies`),
and a policy rejection records the rejecting reference
(`status.rejectedByPolicy`), identified as session or guardrail in that list.
The deep link for one request is
`/control/agent?tab=approvals&approval=modification&request=<url-escaped namespace/name>`.
The detail card leads with the typed preview and the server-derived reason; the
technical YAML and diff sit behind a collapsed disclosure.

A submission answers 202 with a receipt. Its `kind` is `ModificationRequest`, its
`requestId` is the `mr-...` name, and its `waitingOn`, `nextAction`,
`expiresAt` and `links.console` follow [Asynchronous results](#asynchronous-results).
`await_request` is the bounded wait; `cancel_request` withdraws a pending
request; a terminal record stays readable and is never retried. A default-approved
submission normally answers with its terminal `Applied`, `Failed` or `Unknown`
receipt because it executes once before the call returns; while it is `Executing`
the receipt waits on `execution`.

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
these thresholds; its normal two-stage decision and its embedded session-policy
default approval are described under
[Modification requests](#modification-requests).

## Who may see and who may decide

This section covers `PermissionRequest`. A `ModificationRequest` uses its own
derived visibility and authority rule, described under
[Modification requests](#modification-requests): the session owner sees their
own request; eligible target administrators (tenant or project administrators
governing the target's scope, and platform administrators only for
platform-owned targets) see and decide; platform administrators stay read-only
for other users' tenant-targeted requests; and a reviewer has no modification
decision right. A session's embedded policy is visible to and managed only by
the owner of its session, carried as part of the session; default-approved
requests are read-only for their owner and the normal target authorities, with
no human decision actions.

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

Connect a resource session to `/mcp`. For a resource group, select the
environment anchors and enable the environment capability. The
`agent_environment` tool describes the connection. Grant it for the family,
or grant individual environment tools to keep a narrower list. Each call
uses the live membership, template and environment policies, operation limits
and session capabilities. If multiple environments are selected, pass
`env_id`. The 25 operations include `env_delete`, `env_expose` and
`middleware_mount` with actions `catalog`, `list`, `create`, `attach` and `detach`.

An environment is bound to a group through one namespaced `AgentEnvironment`
anchor owned beside its resources; the runtime, services, Secrets, network
policies, dedicated middleware and exposed endpoints join the group through the
anchor's ownerReferences rather than a label of their own. Binding or releasing
an environment changes only that anchor's `kubecube.io/resource-group` label.
Groups also declare ordinary namespaced Kubernetes and custom resources directly,
and their owner chains join the same way. Cube sends a short-lived, single-use authorization to AgentEnv at
`/mcp/internal/environment`. The service checks the environment ID, live
anchor UID and group membership before execution. The retired `/mcp/group`
route continues to return HTTP 410 to resource session clients.

The group's `spec.templatePolicy` bounds which template names an anchor may
declare, and agentenv enforces the same policy beyond declaration: a dynamic
middleware attachment is checked against the anchor's complete resulting
template set, and the middleware catalog filters by the bound group's policy
(becoming empty when the group refuses the anchor's environment template). A
bound anchor whose group no longer exists in its namespace has no live policy;
an unreadable group refuses attachment and catalog rather than bypassing it.
The agentenv service identity therefore needs `list resourcegroups` access in
the environment namespace; adopting pre-anchor environments through its
`POST /api/v1/agentenv/v1/admin/legacy-anchors/migrate` call additionally
needs get and patch access to the recorded environment resources.

### AgentEnv gateway sessions

Create a dedicated tenant or project session for independent environments,
repositories, application blueprints, app environments and pipeline runs.
For example, send the following body to `POST /api/v1/cube/agentsessions/preview`
and then to `POST /api/v1/cube/agentsessions` after reviewing the returned
`agentEnvGateway` selection. Replace the project and cluster before use.

```json
{
  "metadata": {"name": "app-observer"},
  "spec": {
    "scope": {"kind": "Project", "ref": {"name": "demo", "cluster": "member-a"}},
    "mode": "readonly",
    "selection": {"mode": "All"},
    "capabilities": ["environment"],
    "tools": ["list_permissions"],
    "approval": {"defaultAction": "Auto"},
    "agentEnvGateway": {"scope": "user", "tools": ["env_list", "project_list", "app_env_get", "pipeline_run_logs"]}
  }
}
```

The resource mode limits Kubernetes operations. Every selected gateway tool
runs directly after authorization, including any selected writes. Choose
the smallest explicit list. Empty lists are rejected. To change this
delegation, create a replacement session, check the new connection and
revoke the old one. A session without this field gains no gateway access.

| Gateway scope | Catalogue | Boundary |
|---|---|---|
| `user` | 52 | The owner's resources in the session scope |
| `ci` | 52 | An administrator of the selected scope can also manage other owners' resources |
| `env` | 33 | Set `environmentID` to one owned instance. Calls take no environment selector |

The gateway uses native AgentEnv names and schemas, including all five
middleware management tools. Read the current names from
`GET /api/v1/agentenv/v1/mcp-gateway/tools?scope_type=user` with the console
identity. Use `ci` or `env` for the other catalogues. Refresh the embedded
catalogues with `go generate ./pkg/mcp` after changing providers in the
sibling AgentEnv checkout. Run the generator with Go 1.22 or later.

Cube resolves the live tenant or project and cluster namespaces. Provisioning
requires permission to create deployments at the destination. A group binding
also requires permission to update the resource group. Open a resource-group
session to operate on bound environments. The original single-environment
and PAT endpoints remain available with their existing credentials.

The resource endpoint accepts JSON-RPC requests up to 4 MiB and returns
native MCP content blocks, including screenshot images. A shell command
can request up to 300 seconds within the session lifetime.

### Resetting a workspace

Upgrade `kubecube-agentenv` before publishing this MCP catalogue. Earlier
backends treated omitted reset flags as enabled and could run hooks or a
template script implicitly. Refresh the client's tool list after upgrading.

For the resource MCP endpoint, pass `env_id` when the session selects several
environments. Both reset tools require the reset capability. Review the affected
data before calling `env_reset`. Every action defaults to off. Select at least
one action or the request fails.

| Argument | Effect when selected |
|---|---|
| `reset_git: true` | Discard uncommitted changes and remove untracked, non-ignored files in every configured checkout. Save any work you need first. |
| `reset_browser: true` | Clear browser cookies, cache and storage. |
| `reset_middlewares: true` | Re-run all eligible dedicated SQL seeds. Bindings with reset hooks are excluded. |
| `reset_hooks: ["cache"]` | Run only the named binding hooks. A shared instance can affect other environments. |
| `reapply_network_policy: true` | Reapply the environment network policy independently of destructive reset actions. |
| `reset_script: true` | Run the template's reset script. Review its contents before opting in. |

If you have a reset preview, pass its revision as `preview_revision` to
`env_reset`. A stale revision stops the reset. Review the updated targets
before retrying. A revision alone does not select any actions.

To restore a single dedicated SQL seed, call `middleware_reset_seed` with a
non-empty binding alias such as `{"env_id":"dev","alias":"orders"}`. This
leaves other bindings, reset hooks, the template script, Git and browser state
untouched.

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
Normally a default-approved request is created `Executing` and its submission
already finishes it, so the receipt is terminal; an open `Executing` request
waits on `execution`.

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
modification request tools, which record a request for the normal human
approval path or, when the session's embedded policy pre-approves that member
and tool, execute once as the owner. That create body also accepts
top-level `modificationApproval` (the same embedded policy value an ordinary
session carries under `spec.modificationApproval`), and the policy is validated
against the group and the caller's live RBAC. A
namespace-grain workspace has only `analyze`, carrying the grain's own readonly
tool set, because it has no sandbox, and refuses a non-empty embedded policy.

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
  approval or a session's embedded default approval. The sandbox write class never
  reaches a group, and neither a per-request approval nor a default approval
  creates an authorization, token, tool or execution mode or can be saved for a
  later write. A modification write is always one content-bound, one-shot
  `ModificationRequest`: either human-approved per request and executed once as
  the final approver, or default-approved by the session's embedded policy for a
  named group member and tool and executed once as that owner under live
  checks. Direct operations remain a separate, pre-authorized path (a manual
  `AgentPermission` naming the operation with `execution: direct`), and a
  `ChangeRequest` reaches production only when a person lands it through their
  own tooling.
- No arbitrary, multi-target, scheduled or unattended modification beyond the
  owner's explicit embedded standing default approval. The request catalogue is
  four typed operations on one target: there is no arbitrary write tool, generic
  manifest apply, arbitrary patch, script, multi-target transaction,
  cross-cluster or cross-tenant request, approve-now/execute-later path or
  automatic retry.
  Default approval only skips the per-request human wait for the named group
  member and tool while rechecking live group membership, target UID and owner
  RBAC; it is not a quota or a general write capability. `Applied` records Kubernetes
  acceptance, not rollout completion.
- No `Secret` read, and no authorization that names one.
- No MCP-side approval. Every human decision — per-request consent/approval or a
  session owner's standing default approval embedded on the session — is made
  through the human API (the console). The agent surface has no tool that
  decides, approves, configures a session or guardrail policy or separately
  executes a modification request; a default-approved submission is executed by
  the platform as the owner under the session's pre-existing embedded policy.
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
  consent, authority approval, default approval, rejection, cancellation,
  execution, deadline timeout and execution-claim expiry, plus refused decisions
  and read-side denials. A decision record carries the actor, ledger order,
  digest, remaining quorum and escalation; a default approval records the
  requesting session as its policy reference, tool, owner, time and digest, and
  is joined to its single execution in a `ModificationRequest.DefaultApprove`
  event, while the creation event and the `AgentTool.Call` chain retain the
  request identity and final status. A record names the applicable policy
  references (session first when applied, then guardrails) and, for a policy
  rejection, the rejecting policy and reason; an execution record carries the
  attempt UID, executor, outcome and member request UID. Session policy changes
  record `AgentSession.CreateModificationApproval`,
  `AgentSession.UpdateModificationApproval` and
  `AgentSession.DeleteModificationApproval` with the actor, session namespace,
  name and UID, owner, changed spec, outcome and reason, including clearing.
  Replacing a terminal same-name session emits `AgentSession.Rebuild` with the
  previous UID and phase, the carried policy, outcome and reason, plus the new
  UID and owner once the replacement exists; it remains after the old record is
  deleted. Guardrail `ModificationApprovalPolicy` create, update
  and delete record the actor, scope, scope identity and full spec, without
  session fields; refused policy attempts are recorded too.
- The tool-call and modification events carry `sessionUID`, `groupUID`,
  `permissionUID` (when a permission decision ran), `requestId`, `tool`,
  `decision`, `argsHash` and `result`, and the CSV export includes all eight
  fields. `GET /api/v1/cube/audit` filters by `sessionUID`, `groupUID`,
  `requestId` and `tool`.
