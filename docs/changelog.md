# Unreleased

- Resource group sessions can isolate business replicas, validate selected edits and submit an immutable change for a single final decision. Ordinary legacy non-Helm change rules require manual review. See [deployment and migration](session-sandbox.md).

- Add the workspace Helm API for release inventory, guarded adoption, previews, independent approvals, execution and history. Support project grants for Git over HTTPS, indexed HTTPS Chart repositories, OCI and offline packages.

# v1.8.9

- Admit scoped modification requests and carry the environment target cluster through the approval decision.

# v1.8.8

- Use session approvals for Gateway calls and scoped Kubernetes operations. Use sandbox.enabled as the sole session sandbox switch.

# v1.8.7

- Apply administrator resource and operation defaults through the same decision and validation path as session overrides.

# Cube image v1.8.5 and MCP image v0.1.2

- Use one session approval policy and resume live Pod exec, environment shell, file and browser calls after consent. Upgrade the session CRDs and console together.

# v1.9.3

## Fix
- Keep AI read and single-operation requests private until their owner
  explicitly asks for help. One live, authorized decision suffices. Formal
  change policies are unchanged. Upgrade Cube and the console together.
  Confirm an ordinary owner can see a private request and another account
  cannot. Withdraw and resubmit older modifications with incompatible approval
  counts or automatic escalation. See [MCP approval](mcp.md#who-may-see-and-who-may-decide).
- Exclude Secrets from resource group counts using the same discovery rules as
  the member list. Existing groups refresh on the next controller reconciliation.
- Report tenant and project session boundaries and the metadata baseline in
  `list_permissions`. Read-only sessions with the Kubernetes capability and
  selected get or list tools can read basic Pod, Service and Deployment
  metadata under the owner's live RBAC. Denied lists previously looked empty.
  Upgrade cube and kubecube-mcp together, refresh the MCP tool list, then
  call `describe_session` and use a returned namespace with `list_resources`.
  Clients should handle permission refusals separately from empty results.
- Use the parsed upstream authority for the cluster proxy Host header so WebSocket upgrades can reach Pod endpoints.

## Feature
- Allow permanent [Agent sessions](mcp.md#session-lifetime) with `spec.ttl` set
  to `"0s"` when no group limit applies. Upgrade the API server, webhook and
  controller together before enabling the console option. Verify that a new
  permanent session becomes Ready with the Permanent condition.
- Add explicit AgentEnv gateway sessions to `/mcp` for independent environments, projects, applications and pipelines. Existing sessions keep their permissions. Upgrade the AgentSession CRD and AgentEnv before enabling the new console workflow. See [gateway sessions](mcp.md#agentenv-gateway-sessions).
- let resource groups declare ordinary namespaced Kubernetes and custom
  resources as members alongside environment anchors: any existing namespaced
  object outside the platform denylist can be declared, released and listed
  again, with its ownerReference closure joining the group; environment anchors
  remain declarable and their `spec.templatePolicy` validation applies only to
  anchors. Candidate answers walk the namespace and offer top-level anchors,
  Kubernetes and custom resources while excluding owned children, Secrets,
  Events, platform records and taken members; namespace-grain workspaces can
  declare ordinary resources but still refuse environment anchors. The group's
  `scope.allowedKinds`/`deniedKinds` remains an authorization policy over what
  a session may reach, not a declaration filter.
- make `AgentEnvironment` (`app.kubecube.io/v1`, namespaced) the environment's
  structural group anchor: agentenv creates one anchor per environment carrying
  the environment id, name, template and current middleware templates, and
  runtime, middleware, sync and exposed resources join the group through the
  anchor's ownerReferences instead of carrying group labels of their own.
  Environment anchors remain declarable and releasable alongside ordinary
  namespaced Kubernetes and custom resources; binding or releasing an anchor
  changes one label. `ResourceGroup`
  gains `spec.templatePolicy` (allow/deny environment and middleware template
  names, validated on create and update and checked when an anchor is
  declared), `scope.allowedKinds`/`deniedKinds` is enforced as an authorization
  kind policy in agent decisions, sandbox writes and modification requests
  (checked again at execution) with the anchor exempt, namespace-grain
  members refuse anchor binding while ordinary member declarations remain
  available, and the agent proxy preserves an explicit
  SSA field manager so spec and label writers remain separate.
- let agentenv enforce a group's `spec.templatePolicy` on dynamic middleware
  attachment (against the anchor's complete resulting template set) and on the
  middleware catalog (filtering by the bound group's policy and returning an
  empty catalog when its environment template is denied): a bound anchor whose
  group no longer exists in its namespace has no policy, while an unreadable
  group refuses attach and catalog instead of bypassing the policy; add the
  explicit platform-administrator route
  `POST /api/v1/agentenv/v1/admin/legacy-anchors/migrate` that adopts
  pre-anchor environments one at a time, adding anchor ownerReferences,
  restoring membership only when surviving old labels, the cached group UID,
  the live group and its template policy agree, leaving old labels inert,
  skipping failed, deleted and app-baseline environments and namespace-grain
  clusters, reporting per-environment outcomes, and recording completion so a
  rerun does not undo a later unbind.
- add human-authorized, content-bound modification requests for sandbox AI
  sessions: `request_scale_workload`, `request_set_container_image`,
  `request_restart_workload` and `request_delete_workload` submit one typed,
  single-target operation as an immutable `ModificationRequest` with a pinned
  target UID and resourceVersion, a server-generated before/after preview and
  an optional read-only technical snapshot. Unless the requesting session's
  embedded default approval covers the declared member and tool, only the
  session owner can consent; dev and staging require one approval and production
  requires two distinct approvers, and the owner's consent counts toward that
  total only when they hold live target RBAC. The approval that reaches quorum
  immediately executes once as that same human through Kubernetes impersonation
  and no agent-session group, and records `Applied`, `Failed` or `Unknown`; no
  approval or default approval creates a grant, token or direct authorization.
- embed each session's modification-approval policy in the `AgentSession` itself
  (`spec.modificationApproval`: default action, decision timeout, allowed
  request tools and declared default-approved members/tools). It is the only
  policy that may pre-approve members; creating a session may configure it,
  `PUT /api/v1/cube/agentsessions/:namespace/:name/modification-approval` (owner
  only) replaces or clears it, revoking keeps it inert on the retained terminal
  record, and deleting the session object removes it. A clone creates a new-name
  session with an explicit copy of the owner's source policy (source retained);
  a same-name rebuild of an owned terminal session (`recreate: true`) deletes
  the old `AgentSession` record, creates a replacement with a new UID, inherits
  the old policy by default unless the request supplies another or `{}` clears
  it, and records `AgentSession.Rebuild`; old audit events,
  `ModificationRequest` records and grants remain, while the old session object
  is gone. An empty/default-only policy is normalized away, the console sends
  an explicit `{}` when clearing, the preset `/ai-sessions` create accepts
  top-level `modificationApproval`, and a namespace-grain workspace refuses a
  non-empty policy.
- let the embedded session-policy default approval skip human consent and the
  authority quorum: a matching submission (exact tool, member and target UID,
  still a declared group member, owner still holding live member RBAC) starts
  `Executing` and executes immediately once as the session owner in every
  environment with live checks; stale UID, membership or owner RBAC is refused
  before a request exists, guardrail `Reject` and excluded tools still win,
  pending requests are not retroactively approved, and replay never re-executes.
  `status.defaultApproval.policy` is the requesting `AgentSession` reference;
  `status.policies` records that session reference first and then applicable
  guardrails, and the request has no consent, approval ledger or human actions.
- make `ModificationApprovalPolicy` administrator guardrails only: scopes
  `tenant`, `project` and `platform`, with `defaultAction` (`Manual` or
  `Reject`), an allowed-tools intersection and a 1-minute to 24-hour decision
  timeout (the 15-minute platform default is never extended), with `Reject`
  winning, default-deny deadline expiry to `TimedOut` and execution-claim expiry
  to `Unknown`. `scope: session`, `owner`, `sessionRef` and
  `defaultApprovedMembers` are removed and rejected (400); the API lists only
  guardrails the caller may manage, and guardrail mutations audit the full spec
  without session fields. Guardrails remain restrictive and cannot pre-approve.
- move policy management out of 审批: the console's manager-only `策略` tab holds
  tenant, project and platform guardrails, while each owned session row in a
  resource group has an `审批策略` action for that session's embedded policy;
  the create dialog can configure or inherit a policy (`继承策略自` lists the
  caller's owned sessions, including recycle-bin records), `克隆会话` copies it
  to a new name and `重建会话` warns before replacing a terminal same-name
  session; clearing sends an explicit empty policy. Ordinary owners reach
  resource groups and their modification queue. Queue rows and details carry a
  distinct `默认审批通过` badge with the session policy reference and UID,
  owner/executor and tool, suppress consent/approve/reject/cancel controls and
  human approval progress, and show the `Executing` or terminal state. Audit
  records the complete request chain — creation, consent, approvals and
  rejections with ledger order and remaining quorum, escalation, policy
  rejection, an explicit `ModificationRequest.DefaultApprove` event with the
  session reference/owner/digest and its single execution, execution
  attempt/executor/result, timeout, expiry and target/RBAC refusals — and adds
  `AgentSession.CreateModificationApproval`, `UpdateModificationApproval`,
  `DeleteModificationApproval` and `AgentSession.Rebuild` with the session
  identity (for a rebuild, the previous identity and phase, then the new
  identity once created), owner, policy spec, outcome and reason.
  `AgentTool.Call` records now also carry the matched permission UID, target,
  argument/result digests and route-accurate tool names without logging bodies
  or Secret content.
- add the `agent_environment` session capability so an AI using a resource
  group's MCP session can use that group's isolated agent environment: both AI
  presets, the built-in readonly/sandbox defaults and namespace-grain sessions
  carry the tool; `GET /agent/environment` answers the environment MCP
  endpoint, and `GET /agent/session` exposes the authenticated session's scope
  (never its token or token id) for the optional environment component's gate.
  The environment's composite record is not a group member; an anchor is created
  beside it and joins a group only when bound.
- extend the AI session lifetime surface: the platform ceiling is now 24 hours,
  and the preset AI access API accepts `ttlSeconds: -1` for an effectively
  unlimited lifetime when the group sets no `maxSessionTTL`. The session still
  records a far-future expiry and signs an expiring, revocable token, so only
  an explicit stop or revoke ends it
- add the preset-bounded AI access API for a resource group: `GET
  /resourcegroups/:ns/:name/ai-presets` and `POST .../ai-sessions` (create,
  get, token, renew, revoke) resolve `analyze` (readonly) and `sandbox` (all
  tools except direct operations) server-side, enforce the group and platform
  session bounds, sign the session token only when the session is Ready, rotate
  the token on renewal, and are authorized by a new `resourcegroups.ai` item
  (`resourcegroups/ai`) granted to the built-in administrator roles. The token
  is returned only once to the internal onboarding caller and is never stored
  on the session.
- agent authorizations now name **operations** rather than only read tools, so
  one `AgentPermission` can express arbitrary namespaced GVK targets (including
  CRDs), class-wide selectors such as every Deployment in the authorized
  namespaces, exact objects pinned by UID, exclusions, Allow/Deny rules and TTL.
  Apply, delete and exec require an explicit `direct` execution mode; exec can
  constrain containers, command prefixes, interactivity and timeout. A
  group-scoped manual authorization is applicable to every session of that
  group, while session-scoped grants stay bound to one session.
- manual authorizations can be configured from bounded pickers instead of free
  text: `GET /resourcegroups/:ns/:name/permission-options` answers the
  namespaced kinds discovery resolves, objects in the requested namespaces
  (including group members and owned children) with their UIDs, and unique
  label/annotation pairs, bounded to 2,000 objects and 200 pairs per metadata
  list. It is gated by the same `create agentpermissions` permission as
  saving, runs in the member cluster as the caller, skips Secrets, Events and
  platform records, and caps the requested namespaces. Selecting a kind
  widens the object read to that kind; the dialog keeps typed-value fallback
  when a list is truncated or the caller cannot list a kind.
- the agent surface adds `list_resources`, `resource_apply`, `resource_delete`
  and `pod_exec` tools. Lists are filtered object by object through the same
  operation decision as single-object reads; apply uses server-side apply and
  returns object identity rather than its manifest; exec runs a non-interactive
  command in one Pod and never returns the Pod manifest. Direct operation tools
  are offered only to sandbox sessions and still require an operation grant
  with the direct execution mode.
- sandboxes can be configured with an `AgentSandboxNetworkPolicy`: ingress is
  always denied, egress is denied by default, and DNS, the resource group's
  namespace or explicit CIDR/port/protocol destinations can be allowed. A
  session-scoped policy wins over a group-scoped one, and the existing closed
  policy remains the fallback when no object configures one.
- namespace-grain workspaces support the readonly agent centre: platform
  administrators can list, create, read, modify and delete resource groups,
  declare and release members, and open, revoke and issue tokens for readonly
  sessions. Agent objects are stored in a pivot namespace derived from the
  cluster UID and the managed namespace, so members that both own a namespace
  named `gym` never share objects; that storage namespace is labelled as
  internal agent storage and excluded from space inventory, onboarding and
  livedata. Readonly sessions read through the stored member credential under
  the platform-administrator boundary and keep the existing group baseline,
  AgentPermission and permission-loader decisions; sandbox sessions, change
  requests, manual authorizations and permission approvals remain unavailable
  for a grain, and non-administrators are refused at the pivot
- a resource group now answers the objects in its namespace that a person can
  declare next (`GET /resourcegroups/:ns/:name/members/candidates`): the
  picker reads the useful workload, configuration, routing and policy kinds
  (a group's `allowedKinds` replaces that default list), applies the
  declaration rules, excludes current members, Secrets, Events, owned
  children, denied kinds and platform/agent/plumbing kinds, and is gated by
  the declaration permission. Namespace-grain groups read it with the stored
  credential under the platform-administrator boundary and answer the logical
  namespace. The add-member dialog uses it as a searchable picker while
  manual entry remains available for any other namespaced kind
- an AI session can read and propose through a dedicated surface, with its own
  credential: sessions are records the platform issues a token for once they are
  Ready, and every call is decided by the group's live membership plus the
  session's authorizations. A sandbox session gets a namespace, a limit range, a
  quota and a deny-by-default network policy in the member, and can write only
  there; production is reached only when a person lands a change request.
- approvals are decided by a ledger: two distinct approvers in prod, the requester
  never counting, and a request the session already holds is approved without
  asking anybody.
- asynchronous tools answer a receipt and a bounded long poll instead of holding
  the connection, and retries are answered rather than repeated.
- each tool call is recorded in the audit log with the session, the group, the
  tool, the decision and the duration.
- who may see and who may decide a permission request is derived from the scope
  it asks for: a tenant or project administrator of the scope the request reaches
  into, or a `reviewer` bound to it (a platform-scoped reviewer decides the
  platform's queue), may decide it; a platform administrator sees it read-only with
  the tenant to route it to; and the owning session watches its own. The list answers that verdict per row instead of refusing the page, and
  the decision endpoint re-checks it before writing the ledger, so
  `permissionrequests/status` update alone no longer approves a request reaching a
  namespace the caller does not administer, and a platform administrator's
  cluster-wide verbs deliberately do not count as authority over a tenant.

## BugFix
- one-command member onboarding reaches a pivot over plain HTTP or a self-signed
  HTTPS certificate: the generated command carries `--console` explicitly (a
  piped script has no original URL to infer), fetches the bootstrap with
  `curl -k`, and runs the pipeline under `set -o pipefail` so a failed download
  no longer exits 0. The one-time token now mints a per-cluster
  `kubecube-onboard-<hash>` identity bound to the chart's `warden-role` and to a
  ClusterRole that allows `get`/`patch` only on its own `Cluster`, replacing the
  shared `kubecube-onboard` account whose create-only rule made
  `install_member.sh` refuse a working credential. The command also carries
  `KUBECUBE_IMAGE_REGISTRY`, `KUBECUBE_IMAGE_PROJECT` and `KUBECUBE_IMAGE_TAG`
  from the cube deployment, so online members can pull from the pivot's built-in
  registry
- the install bundle's archives are written with `--no-xattrs`; GNU tar no longer
  prints an "Ignoring unknown extended header keyword" warning for every file
  when the bundle is extracted on Linux
- resolve the sibling chart from the local cube script and preserve full warden image references
- keep terminal `AgentSession` phases final across in-flight reconciliations and
  retry human revocations on conflict: a stale controller status write from a
  pre-revoke `Ready` snapshot can no longer overwrite `Revoked` (or swap
  terminal reasons), so an immediate same-name rebuild reliably sees the
  terminal record instead of a resurrected `Ready` session
- a ResourceQuota whose `kubecube.io/quota` parent does not exist is now admitted
  as an orphan instead of being refused by the ResourceQuota webhook. A tenant
  may hold no `CubeResourceQuota`; the child's own hard limits still apply, and
  an existing parent still enforces its ceiling. This unblocks sandbox creation
  for such tenants
- an AgentSession whose sandbox objects cannot be created now records the
  admission or API error on its `SandboxProvisioning` condition instead of
  leaving the last `NamespaceCreated` message in place. The condition is cleared
  once the objects exist, so the next ordinary wait (owner RBAC) is the one it
  shows
- a change request or permission request rejection now keeps the reviewer's
  optional reason in the existing status message, with the legacy
  `rejected by <user>` shape when no reason is sent; invalid JSON and reasons
  longer than 500 Unicode characters are refused before the object is changed
- a namespace-grain member can now be onboarded and operated with a credential
  that holds permissions only in its one managed namespace: the agent install
  set stays inside that namespace (a valid Role, ServiceAccount, local
  kubeconfig Secret and a non-privileged Deployment), L1 reads work before the
  agent is ready, and the anchor survives the status subresource. Console
  operations on a namespace-grain member execute as the submitted credential and
  are limited to platform administrators, because a namespace-only credential
  cannot impersonate console users; kubectl kubeconfig download/CloudShell are
  not offered for that grain. Readonly agent sessions use the stored credential
  and derived pivot storage; sandbox and write sessions are not offered
- a namespace-grain member's heartbeat is published by the agent into its
  managed namespace and pulled by the pivot with the stored credential, so the
  member no longer needs a route back to the pivot's API for the cluster to
  report normal; an unchanged heartbeat ages out on the pivot's clock, and
  cluster-grain HTTP heartbeats are unchanged
- cluster landscape data carries `nodeReadyCount` (Ready nodes) alongside
  `nodeCount` and `managedNamespaceCount` (spaces at ownership level `space`)
  alongside `namespaceCount`; a namespace-grain member reports its one managed
  namespace without inventing a cluster-wide node or namespace total
- authorization queries for a namespace-grain member use the pivot's
  platform-administrator boundary instead of asking the member's RBAC, which
  cannot answer for an impersonated user: `/authorization/resources`,
  `/authorization/access` and `/authorization/authitems/permissions` answer
  promptly for a grain, so the console can load write permissions for its
  managed namespace

# v1.9.2

## Feature
- the user kubeconfig endpoint accepts a `cluster` parameter and answers with that cluster's context only, which is what a cloud shell session fetches
- a member cluster's network type defaults to `cilium`, the CNI the installer now
  installs. The value is metadata on the cluster record: the platform reads a
  member's networking from the cluster itself, never from this field, so a member
  running any CNI is onboarded the same way

## BugFix
- the namespace ownership label value separates its kind from its name with `-`
  instead of `:`: a label value may only carry alphanumerics, `-`, `_` or `.`, so
  the API server rejected every tenant and project namespace the controllers
  tried to create and tenancy never got past its first reconcile
- a project whose tenant has no `spec.namespace` yet is requeued instead of
  failed. The project controller can reconcile before the tenant controller has
  recorded it, and it returned an error for that: a reconciler error logs a stack
  trace and waits out an exponential backoff, so a freshly created project took
  minutes to get its namespace instead of seconds. A project that carries no
  tenant label at all is still an error, because that is a misconfiguration
  rather than a race

# v1.9.1

## BugFix
- fix user scope  [#360](https://github.com/kubecube-io/KubeCube/pull/360)
- fix test user  [#358](https://github.com/kubecube-io/KubeCube/pull/358)

## Dependencies

- nginx-ingress v0.46.0
- helm 3.12
- metrics-server v0.4.1
- elasticsearch 7.8
- kubecube-monitoring 15.4.8
- thanos 3.18.0
- logseer v1.0.0
- logagent v1.0.0
- kubecube-audit v1.2.0
- kubecube-webconsole v1.2.4

# v1.9.0

## Feature
- add a choice to create tenant project ns or not  [#349](https://github.com/kubecube-io/KubeCube/pull/349)
- update user belong to project info [#347](https://github.com/kubecube-io/KubeCube/pull/347)
- add warden gc work [#344](https://github.com/kubecube-io/KubeCube/pull/344)
- Feature cube k8s proxy [#343](https://github.com/kubecube-io/KubeCube/pull/343)
- optimize: add api for list cuberesourcequota[#342](https://github.com/kubecube-io/KubeCube/pull/342)
- chore: remove refs to deprecated io/ioutil [#341](https://github.com/kubecube-io/KubeCube/pull/341)
- Feat remove hnc  [#340](https://github.com/kubecube-io/KubeCube/pull/340)

## BugFix
- fix list cube resource quota [#346](https://github.com/kubecube-io/KubeCube/pull/346)

## Dependencies

- nginx-ingress v0.46.0
- helm 3.12
- metrics-server v0.4.1
- elasticsearch 7.8
- kubecube-monitoring 15.4.8
- thanos 3.18.0
- logseer v1.0.0
- logagent v1.0.0
- kubecube-audit v1.2.0
- kubecube-webconsole v1.2.4

# v1.8.9

## BugFix
- Add switch for swag [#336](https://github.com/kubecube-io/KubeCube/pull/336)

## Dependencies

- hnc v1.0
- nginx-ingress v0.46.0
- helm 3.5
- metrics-server v0.4.1
- elasticsearch 7.8
- kubecube-monitoring 15.4.8
- thanos 3.18.0
- logseer v1.0.0
- logagent v1.0.0
- kubecube-audit v1.2.0
- kubecube-webconsole v1.2.4

# v1.8.9

- Admit scoped modification requests and carry the environment target cluster through the approval decision.

# v1.8.8

## BugFix
- fix log api [#335](https://github.com/kubecube-io/KubeCube/pull/335)
- fix proxy log stream [#334](https://github.com/kubecube-io/KubeCube/pull/334)

## Dependencies

- hnc v1.0
- nginx-ingress v0.46.0
- helm 3.5
- metrics-server v0.4.1
- elasticsearch 7.8
- kubecube-monitoring 15.4.8
- thanos 3.18.0
- logseer v1.0.0
- logagent v1.0.0
- kubecube-audit v1.2.0
- kubecube-webconsole v1.2.4

# v1.8.7

## BugFix
- fix list deployment bug [#331](https://github.com/kubecube-io/KubeCube/pull/331)

## Dependencies

- hnc v1.0
- nginx-ingress v0.46.0
- helm 3.5
- metrics-server v0.4.1
- elasticsearch 7.8
- kubecube-monitoring 15.4.8
- thanos 3.18.0
- logseer v1.0.0
- logagent v1.0.0
- kubecube-audit v1.2.0
- kubecube-webconsole v1.2.4

# v1.8.6

## BugFix
- fix warden delete sync bug [#329](https://github.com/kubecube-io/KubeCube/pull/329)

## Dependencies

- hnc v1.0
- nginx-ingress v0.46.0
- helm 3.5
- metrics-server v0.4.1
- elasticsearch 7.8
- kubecube-monitoring 15.4.8
- thanos 3.18.0
- logseer v1.0.0
- logagent v1.0.0
- kubecube-audit v1.2.0
- kubecube-webconsole v1.2.4

# v1.8.5

## BugFix
- add pod status reason and fix deployment [#324](https://github.com/kubecube-io/KubeCube/pull/324)
- update containerd version [#322](https://github.com/kubecube-io/KubeCube/pull/322)
- fix watch request [#321](https://github.com/kubecube-io/KubeCube/pull/321)

## Feature
- Feat expose klog set [#305](https://github.com/kubecube-io/KubeCube/pull/318)
- add configmap history(alpha)  [#301](https://github.com/kubecube-io/KubeCube/pull/319)
- add pod reason for pvc and query pod in all namespace [#327](https://github.com/kubecube-io/KubeCube/pull/327)
- support to change log level when running [#326](https://github.com/kubecube-io/KubeCube/pull/326)
- optimize code lint [#328](https://github.com/kubecube-io/KubeCube/pull/328)

## Dependencies

- hnc v1.0
- nginx-ingress v0.46.0
- helm 3.5
- metrics-server v0.4.1
- elasticsearch 7.8
- kubecube-monitoring 15.4.8
- thanos 3.18.0
- logseer v1.0.0
- logagent v1.0.0
- kubecube-audit v1.2.0
- kubecube-webconsole v1.2.4

# v1.8.4

## Bugfix
- ignore cluster init error and keep retry background [#305](https://github.com/kubecube-io/KubeCube/pull/305)
- fix gpu const [#301](https://github.com/kubecube-io/KubeCube/pull/301)
- add paginate for cluster infos [#298](https://github.com/kubecube-io/KubeCube/pull/298)
- move binding ctrls to warden [#307](https://github.com/kubecube-io/KubeCube/pull/307)

## Dependencies

- hnc v1.0
- nginx-ingress v0.46.0
- helm 3.5
- metrics-server v0.4.1
- elasticsearch 7.8
- kubecube-monitoring 15.4.8
- thanos 3.18.0
- logseer v1.0.0
- logagent v1.0.0
- kubecube-audit v1.2.0
- kubecube-webconsole v1.2.4

# v1.8.3

## Bugfix
- Reverse time sort [#292](https://github.com/kubecube-io/KubeCube/pull/292)
- Fix string sort [#286](https://github.com/kubecube-io/KubeCube/pull/286)

## Feature
- support daemonsets level [#295](https://github.com/kubecube-io/KubeCube/pull/295)
- support multi yaml deploy  [#294](https://github.com/kubecube-io/KubeCube/pull/294)
- add fuzzy match for get subnamespace [#273](https://github.com/kubecube-io/KubeCube/pull/273)
- audit middleware support to config request headers who is recorded  [#291](https://github.com/kubecube-io/KubeCube/pull/291)
- optimize api errors [#288](https://github.com/kubecube-io/KubeCube/pull/288)
- add api sort [#287](https://github.com/kubecube-io/KubeCube/pull/287)

## Dependencies

- hnc v1.0
- nginx-ingress v0.46.0
- helm 3.5
- metrics-server v0.4.1
- elasticsearch 7.8
- kubecube-monitoring 15.4.8
- thanos 3.18.0
- logseer v1.0.0
- logagent v1.0.0
- kubecube-audit v1.2.0
- kubecube-webconsole v1.2.4

# v1.8.2

## Bugfix
- fix hotplug [#277](https://github.com/kubecube-io/KubeCube/pull/277)
- fix multi cluster sdk delete problem [#276](https://github.com/kubecube-io/KubeCube/pull/276)
- support namespace fuzzy match [#274](https://github.com/kubecube-io/KubeCube/pull/274)
- fix create binding [#273](https://github.com/kubecube-io/KubeCube/pull/273)
- fix get projects [#272](https://github.com/kubecube-io/KubeCube/pull/272)
- fix binding ctrl [#271](https://github.com/kubecube-io/KubeCube/pull/271)
- fix scout nil ptr [#270](https://github.com/kubecube-io/KubeCube/pull/270)
- fix node gpu key [#269](https://github.com/kubecube-io/KubeCube/pull/269)

## Dependencies

- hnc v1.0
- nginx-ingress v0.46.0
- helm 3.5
- metrics-server v0.4.1
- elasticsearch 7.8
- kubecube-monitoring 15.4.8
- thanos 3.18.0
- logseer v1.0.0
- logagent v1.0.0
- kubecube-audit v1.2.0
- kubecube-webconsole v1.2.4

# v1.8.1

## Bugfix
- Fix auth get permission [#256](https://github.com/kubecube-io/KubeCube/pull/256)
- fix node status filter [#258](https://github.com/kubecube-io/KubeCube/pull/258)
- fix fuzzy filter bug [#259](https://github.com/kubecube-io/KubeCube/pull/259)
- modify permission cm data [#260](https://github.com/kubecube-io/KubeCube/pull/260)
- modify node judgement [#262](https://github.com/kubecube-io/KubeCube/pull/262)

## Dependencies

- hnc v1.0
- nginx-ingress v0.46.0
- helm 3.5
- metrics-server v0.4.1
- elasticsearch 7.8
- kubecube-monitoring 15.4.8
- thanos 3.18.0
- logseer v1.0.0
- logagent v1.0.0
- kubecube-audit v1.2.0
- kubecube-webconsole v1.2.4

# v1.8.0

## Feature
- add replicaset func [#250](https://github.com/kubecube-io/KubeCube/pull/250)
- feat: allowed to enable controllers by options [#241](https://github.com/kubecube-io/KubeCube/pull/241)
- modify svc controller log level to debug [#253](https://github.com/kubecube-io/KubeCube/pull/253)

## Bugfix
- fix heartbeat report and merge 1.7.7 back to main [#252](https://github.com/kubecube-io/KubeCube/pull/252)
- update proxy user [#249](https://github.com/kubecube-io/KubeCube/pull/249)

## Dependencies

- hnc v1.0
- nginx-ingress v0.46.0
- helm 3.5
- metrics-server v0.4.1
- elasticsearch 7.8
- kubecube-monitoring 15.4.8
- thanos 3.18.0
- logseer v1.0.0
- logagent v1.0.0
- kubecube-audit v1.2.0
- kubecube-webconsole v1.2.4

# v1.7.7

## Bugfix
- fix auth new transport  [#247](https://github.com/kubecube-io/KubeCube/pull/247)

## Dependencies

- hnc v1.0
- nginx-ingress v0.46.0
- helm 3.5
- metrics-server v0.4.1
- elasticsearch 7.8
- kubecube-monitoring 15.4.8
- thanos 3.18.0
- logseer v1.0.0
- logagent v1.0.0
- kubecube-audit v1.2.0
- kubecube-webconsole v1.2.4

# v1.7.6

## Bugfix
- add cache discovery [#240](https://github.com/kubecube-io/KubeCube/pull/240)
- Fix filter bug [#239](https://github.com/kubecube-io/KubeCube/pull/239)
- fix sort func [#238](https://github.com/kubecube-io/KubeCube/pull/238)
- update proxy identity [#237](https://github.com/kubecube-io/KubeCube/pull/238)

## Dependencies

- hnc v1.0
- nginx-ingress v0.46.0
- helm 3.5
- metrics-server v0.4.1
- elasticsearch 7.8
- kubecube-monitoring 15.4.8
- thanos 3.18.0
- logseer v1.0.0
- logagent v1.0.0
- kubecube-audit v1.2.0
- kubecube-webconsole v1.2.4

# v1.7.5

## Bugfix
- Support delete hnc ns labels [#235](https://github.com/kubecube-io/KubeCube/pull/235)
- support customize ns labels [#234](https://github.com/kubecube-io/KubeCube/pull/234)
- fix resourcequota controller filter [#233](https://github.com/kubecube-io/KubeCube/pull/233)
- fix ns cluster judge [#232](https://github.com/kubecube-io/KubeCube/pull/232)
- fix resourcequota set [#231](https://github.com/kubecube-io/KubeCube/pull/231)

## Dependencies

- hnc v1.0
- nginx-ingress v0.46.0
- helm 3.5
- metrics-server v0.4.1
- elasticsearch 7.8
- kubecube-monitoring 15.4.8
- thanos 3.18.0
- logseer v1.0.0
- logagent v1.0.0
- kubecube-audit v1.2.0
- kubecube-webconsole v1.2.4

# v1.7.4

## Bugfix
- fix node result [#227](https://github.com/kubecube-io/KubeCube/pull/227)

## Dependencies

- hnc v1.0
- nginx-ingress v0.46.0
- helm 3.5
- metrics-server v0.4.1
- elasticsearch 7.8
- kubecube-monitoring 15.4.8
- thanos 3.18.0
- logseer v1.0.0
- logagent v1.0.0
- kubecube-audit v1.2.0
- kubecube-webconsole v1.2.4

# v1.7.3

## Feature
- Update filter method [#168](https://github.com/kubecube-io/KubeCube/pull/168)

## Bugfix
- fix warden sync [#220](https://github.com/kubecube-io/KubeCube/pull/220)

## Dependencies

- hnc v1.0
- nginx-ingress v0.46.0
- helm 3.5
- metrics-server v0.4.1
- elasticsearch 7.8
- kubecube-monitoring 15.4.8
- thanos 3.18.0
- logseer v1.0.0
- logagent v1.0.0
- kubecube-audit v1.2.0
- kubecube-webconsole v1.2.4

# v1.7.2

## Bugfix
- fix cluster info abnormal return [#215](https://github.com/kubecube-io/KubeCube/pull/215)
- Add user raletionship [#214](https://github.com/kubecube-io/KubeCube/pull/214)

## Dependencies

- hnc v1.0
- nginx-ingress v0.46.0
- helm 3.5
- metrics-server v0.4.1
- elasticsearch 7.8
- kubecube-monitoring 15.4.8
- thanos 3.18.0
- logseer v1.0.0
- logagent v1.0.0
- kubecube-audit v1.2.0
- kubecube-webconsole v1.2.4

# v1.7.1

## Bugfix
- fix proxy func label selector  [#212](https://github.com/kubecube-io/KubeCube/pull/212)

## Dependencies

- hnc v1.0
- nginx-ingress v0.46.0
- helm 3.5
- metrics-server v0.4.1
- elasticsearch 7.8
- kubecube-monitoring 15.4.8
- thanos 3.18.0
- logseer v1.0.0
- logagent v1.0.0
- kubecube-audit v1.2.0
- kubecube-webconsole v1.2.4

# v1.7.0

## Feature
- Feat fieldmanager [#201](https://github.com/kubecube-io/KubeCube/pull/201)
- feature: add cluster livedata api [#199](https://github.com/kubecube-io/KubeCube/pull/199)
- Enhance: update wechat image[#198](https://github.com/kubecube-io/KubeCube/pull/198)

## Bugfix
- Fix service extend  [#209](https://github.com/kubecube-io/KubeCube/pull/209)

## Dependencies

- hnc v1.0
- nginx-ingress v0.46.0
- helm 3.5
- metrics-server v0.4.1
- elasticsearch 7.8
- kubecube-monitoring 15.4.8
- thanos 3.18.0
- logseer v1.0.0
- logagent v1.0.0
- kubecube-audit v1.2.0
- kubecube-webconsole v1.2.4

# v1.6.2

## Bugfix
- Fix get ns apis [#203](https://github.com/kubecube-io/KubeCube/pull/203)
- in proxy filter, use label selector first [#202](https://github.com/kubecube-io/KubeCube/pull/202)
- Bugfix delete tenant [#200](https://github.com/kubecube-io/KubeCube/pull/200)

## Dependencies

- hnc v1.0
- nginx-ingress v0.46.0
- helm 3.5
- metrics-server v0.4.1
- elasticsearch 7.8
- kubecube-monitoring 15.4.8
- thanos 3.18.0
- logseer v1.0.0
- logagent v1.0.0
- kubecube-audit v1.2.0
- kubecube-webconsole v1.2.4
# v1.6.1

## Feature

- update warden resource sync [#194](https://github.com/kubecube-io/KubeCube/pull/194)

## Bugfix
- Fix: warden pivot url parse error [#194](https://github.com/kubecube-io/KubeCube/pull/194)
- Fix: query pod list [#196](https://github.com/kubecube-io/KubeCube/pull/196)

## Dependencies

- hnc v1.0
- nginx-ingress v0.46.0
- helm 3.5
- metrics-server v0.4.1
- elasticsearch 7.8
- kubecube-monitoring 15.4.8
- thanos 3.18.0
- logseer v1.0.0
- logagent v1.0.0
- kubecube-audit v1.2.0
- kubecube-webconsole v1.2.4


# v1.6.0

## Feature

- update proxy transport [#188](https://github.com/kubecube-io/KubeCube/pull/188)
- warden support special kubecube scheme [#186](https://github.com/kubecube-io/KubeCube/pull/186)
- widen the number of characters in the cluster name to 100 [#178](https://github.com/kubecube-io/KubeCube/pull/178)
- Feature delete tenant project [#177](https://github.com/kubecube-io/KubeCube/pull/177)


## Bugfix
- Fix: workflow error, missing build in makefile [#184](https://github.com/kubecube-io/KubeCube/pull/184)
- [typos] Fix the swag annotations for HealthyCheck [#183](https://github.com/kubecube-io/KubeCube/pull/183)
- feat: ci-lint [#181](https://github.com/kubecube-io/KubeCube/pull/181)
- fix audit eventTime and userIdentity field [#176](https://github.com/kubecube-io/KubeCube/pull/176)

## Dependencies

- hnc v1.0
- nginx-ingress v0.46.0
- helm 3.5
- metrics-server v0.4.1
- elasticsearch 7.8
- kubecube-monitoring 15.4.8
- thanos 3.18.0
- logseer v1.0.0
- logagent v1.0.0
- kubecube-audit v1.2.0
- kubecube-webconsole v1.2.4


# v1.5.2

## Bugfix

- optimize cluster info api and add query flag for simplify info [#187](https://github.com/kubecube-io/KubeCube/pull/187)

## Dependencies

- hnc v1.0
- nginx-ingress v0.46.0
- helm 3.5
- metrics-server v0.4.1
- elasticsearch 7.8
- kubecube-monitoring 15.4.8
- thanos 3.18.0
- logseer v1.0.0
- logagent v1.0.0
- kubecube-audit v1.2.0
- kubecube-webconsole v1.2.4

# v1.5.1

## Bugfix

- if sorting is not required, return directly in the sorting method [#180](https://github.com/kubecube-io/KubeCube/pull/180)

## Dependencies

- hnc v1.0
- nginx-ingress v0.46.0
- helm 3.5
- metrics-server v0.4.1
- elasticsearch 7.8
- kubecube-monitoring 15.4.8
- thanos 3.18.0
- logseer v1.0.0
- logagent v1.0.0
- kubecube-audit v1.2.0
- kubecube-webconsole v1.2.4

# v1.5.0

## Feature

- feat:<tenant> get namespaces and project by multi tenant [#175](https://github.com/kubecube-io/KubeCube/pull/175)
- feat:<ingress> optimized port check implementation [#173](https://github.com/kubecube-io/KubeCube/pull/173)
- create a NodePort Service to check whether ports conflict [#169](https://github.com/kubecube-io/KubeCube/pull/169)
- support list pod by owner uid like deployment uid [#166](https://github.com/kubecube-io/KubeCube/pull/166) 

## Bugfix

- fix namespace display abnormal [#170](https://github.com/kubecube-io/KubeCube/pull/170)

## Dependencies

- hnc v1.0
- nginx-ingress v0.46.0
- helm 3.5
- metrics-server v0.4.1
- elasticsearch 7.8
- kubecube-monitoring 15.4.8
- thanos 3.18.0
- logseer v1.0.0
- logagent v1.0.0
- kubecube-audit v1.2.0
- kubecube-webconsole v1.2.4

# v1.4.2

## Bugfix

- get cluster resource support filter [#164](https://github.com/kubecube-io/KubeCube/pull/164)

## Dependencies

- hnc v1.0
- nginx-ingress v0.46.0
- helm 3.5
- metrics-server v0.4.1
- elasticsearch 7.8
- kubecube-monitoring 15.4.8
- thanos 3.18.0
- logseer v1.0.0
- logagent v1.0.0
- kubecube-audit v1.2.0
- kubecube-webconsole v1.2.4

# v1.4.1

## Bugfix

- fix capacity memory back [#162](https://github.com/kubecube-io/KubeCube/pull/162)

## Dependencies

- hnc v1.0
- nginx-ingress v0.46.0
- helm 3.5
- metrics-server v0.4.1
- elasticsearch 7.8
- kubecube-monitoring 15.4.8
- thanos 3.18.0
- logseer v1.0.0
- logagent v1.0.0
- kubecube-audit v1.2.0
- kubecube-webconsole v1.2.4

# v1.4.0

## Feature
- Support cluster cn name[#158](https://github.com/kubecube-io/KubeCube/pull/158)

## Bugfix

- version convert fix list bug [#160](https://github.com/kubecube-io/KubeCube/pull/160)
- fix auth access api [#159](https://github.com/kubecube-io/KubeCube/pull/159)

## Dependencies

- hnc v1.0
- nginx-ingress v0.46.0
- helm 3.5
- metrics-server v0.4.1
- elasticsearch 7.8
- kubecube-monitoring 15.4.8
- thanos 3.18.0
- logseer v1.0.0
- logagent v1.0.0
- kubecube-audit v1.2.0
- kubecube-webconsole v1.2.4

# v1.3.1

## Bugfix
- fix multi cluster add error[#156](https://github.com/kubecube-io/KubeCube/pull/156)

## Dependencies

- hnc v1.0
- nginx-ingress v0.46.0
- helm 3.5
- metrics-server v0.4.1
- elasticsearch 7.8
- kubecube-monitoring 15.4.8
- thanos 3.18.0
- logseer v1.0.0
- logagent v1.0.0
- kubecube-audit v1.2.0
- kubecube-webconsole v1.2.2

# v1.3.0

## Feature
- optimize multi cluster sync logic[#150](https://github.com/kubecube-io/KubeCube/pull/150)
- extend cluster info[#151](https://github.com/kubecube-io/KubeCube/pull/151) ,[#154](https://github.com/kubecube-io/KubeCube/pull/154)
- user spec add wechat[#146](https://github.com/kubecube-io/KubeCube/pull/146)

## Clean up
- move resourcequota process form webhook to controller[#152](https://github.com/kubecube-io/KubeCube/pull/152)

## Dependencies

- hnc v1.0
- nginx-ingress v0.46.0
- helm 3.5
- metrics-server v0.4.1
- elasticsearch 7.8
- kubecube-monitoring 15.4.8
- thanos 3.18.0
- logseer v1.0.0
- logagent v1.0.0
- kubecube-audit v1.2.0
- kubecube-webconsole v1.2.2

# v1.2.5

## Feature
- support set cluster is writable[#148](https://github.com/kubecube-io/KubeCube/pull/148)
- add multi filter support[#144](https://github.com/kubecube-io/KubeCube/pull/144)
- user spec add wechat[#146](https://github.com/kubecube-io/KubeCube/pull/146)

## Bugfix
- Fix service nil [#147](https://github.com/kubecube-io/KubeCube/pull/147)

## Dependencies

- hnc v1.0
- nginx-ingress v0.46.0
- helm 3.5
- metrics-server v0.4.1
- elasticsearch 7.8
- kubecube-monitoring 15.4.8
- thanos 3.18.0
- logseer v1.0.0
- logagent v1.0.0
- kubecube-audit v1.2.0
- kubecube-webconsole v1.2.2

# v1.2.4

## Feature
- Feature sign cluster iswritleable[#142](https://github.com/kubecube-io/KubeCube/pull/142)
- Feature support node selector[#141](https://github.com/kubecube-io/KubeCube/pull/141)

## Dependencies

- hnc v1.0
- nginx-ingress v0.46.0
- helm 3.5
- metrics-server v0.4.1
- elasticsearch 7.8
- kubecube-monitoring 15.4.8
- thanos 3.18.0
- logseer v1.0.0
- logagent v1.0.0
- kubecube-audit v1.2.0
- kubecube-webconsole v1.2.2

# v1.2.3

## Feature
- get kubeconfig return file[#137](https://github.com/kubecube-io/KubeCube/pull/137)
- add auth access about readable and writable[#139](https://github.com/kubecube-io/KubeCube/pull/139)

## Dependencies

- hnc v1.0
- nginx-ingress v0.46.0
- helm 3.5
- metrics-server v0.4.1
- elasticsearch 7.8
- kubecube-monitoring 15.4.8
- thanos 3.18.0
- logseer v1.0.0
- logagent v1.0.0
- kubecube-audit v1.2.0
- kubecube-webconsole v1.2.2

# v1.2.2

## Feature
- Feature enhance warden sync extend[#132](https://github.com/kubecube-io/KubeCube/pull/132)
- Feature support pvc mount and support filter by array value[#135](https://github.com/kubecube-io/KubeCube/pull/135)

## BugFix
- fix cluster nil pointor[#133](https://github.com/kubecube-io/KubeCube/pull/133)

## Dependencies

- hnc v1.0
- nginx-ingress v0.46.0
- helm 3.5
- metrics-server v0.4.1
- elasticsearch 7.8
- kubecube-monitoring 15.4.8
- thanos 3.18.0
- logseer v1.0.0
- logagent v1.0.0
- kubecube-audit v1.2.0
- kubecube-webconsole v1.2.2

# v 1.2.1

## Feature
- Feature service extend [#130](https://github.com/kubecube-io/KubeCube/pull/130)
- Apis support multi auth [#127](https://github.com/kubecube-io/KubeCube/pull/127)
- Get user form context [#124](https://github.com/kubecube-io/KubeCube/pull/124) [#122](https://github.com/kubecube-io/KubeCube/pull/122)
- move crd controller to warden [#123](https://github.com/kubecube-io/KubeCube/pull/123)
- Support rbac for crds [#120](https://github.com/kubecube-io/KubeCube/pull/120)
- support retain resources in member cluster [#118](https://github.com/kubecube-io/KubeCube/pull/118)
- Move project tenant controller [#116](https://github.com/kubecube-io/KubeCube/pull/116)
- add swagger doc [#113](https://github.com/kubecube-io/KubeCube/pull/113)

## BugFix
- add repeat ingress domain suffix identification [#129](https://github.com/kubecube-io/KubeCube/pull/129)
- Fix get assigned resource [#128](https://github.com/kubecube-io/KubeCube/pull/128)
- Fix audit outbound [#125](https://github.com/kubecube-io/KubeCube/pull/125)
- Fix filter body [#121](https://github.com/kubecube-io/KubeCube/pull/121)
- fix resource quota populate [#117](https://github.com/kubecube-io/KubeCube/pull/117)

## Dependencies

- hnc v1.0
- nginx-ingress v0.46.0
- helm 3.5
- metrics-server v0.4.1
- elasticsearch 7.8
- kubecube-monitoring 15.4.8
- thanos 3.18.0
- logseer v1.0.0
- logagent v1.0.0
- kubecube-audit v1.2.0
- kubecube-webconsole v1.2.1

# v1.2.0

## Feature
- move resource filter to util [#99](https://github.com/kubecube-io/KubeCube/pull/99)
- adapt hnc ga and use labels spread feature [#98](https://github.com/kubecube-io/KubeCube/pull/98)
- k8s version adaptive convert [#97](https://github.com/kubecube-io/KubeCube/pull/97)
- cluster info add cpu and mem used quota [#96](https://github.com/kubecube-io/KubeCube/pull/96)
- add the access to restapi [#92](https://github.com/kubecube-io/KubeCube/pull/92)
- add audit to yamldeploy, create key, service extend external access[#89](https://github.com/kubecube-io/KubeCube/pull/89)
- kubecube client interface add restful, restmappper, discovery clients [#87](https://github.com/kubecube-io/KubeCube/pull/87)
- yaml deploy change to restclient and use username to auth [#85](https://github.com/kubecube-io/KubeCube/pull/85)
- support set ingress domain suffix [#84](https://github.com/kubecube-io/KubeCube/pull/84)
- Support warden register [#83](https://github.com/kubecube-io/KubeCube/pull/83)
- enhance multi cluster manager pkg [#82](https://github.com/kubecube-io/KubeCube/pull/82)
- update local up script [#81](https://github.com/kubecube-io/KubeCube/pull/81)
- make audit report international [#80](https://github.com/kubecube-io/KubeCube/pull/80)

## BugFix
- Fix version conversion [#101](https://github.com/kubecube-io/KubeCube/pull/101)
- request to login makes error logs in audit middleware [#100](https://github.com/kubecube-io/KubeCube/pull/100)
- Rename clinet.go to client.go [#95](https://github.com/kubecube-io/KubeCube/pull/95)
- remove not exist subResourceQuota [#94](https://github.com/kubecube-io/KubeCube/pull/94)
- update jwt version to dodge attack [#91](https://github.com/kubecube-io/KubeCube/pull/91)
- fix audit middleware to a goroutine [#90](https://github.com/kubecube-io/KubeCube/pull/90)

## Dependencies

- hnc v1.0
- nginx-ingress v0.46.0
- helm 3.5
- metrics-server v0.4.1
- elasticsearch 7.8
- kubecube-monitoring 15.4.8
- thanos 3.18.0
- logseer v1.0.0
- logagent v1.0.0
- kubecube-audit v1.2.0
- kubecube-webconsole v1.2.0

# v1.1.0

## Feature
- auth-proxy in front of k8s-apiserver for proxying kubectl and restful access ([#73](https://github.com/kubecube-io/KubeCube/pull/73), [#67](https://github.com/kubecube-io/KubeCube/pull/67))
- change algorithm of quota [#72](https://github.com/kubecube-io/KubeCube/pull/72)
- add operation of e2e init and end [#68](https://github.com/kubecube-io/KubeCube/pull/68)
- clean up: implement jwt utils to interface ([#64](https://github.com/kubecube-io/KubeCube/pull/64), [#65](https://github.com/kubecube-io/KubeCube/pull/65))
- github login of oAuth2 support [#60](https://github.com/kubecube-io/KubeCube/pull/60)
- warden-init-container can use charts pkg offline or download it from remote [#57](https://github.com/kubecube-io/KubeCube/pull/57)

## BugFix
- fix that can not add customize ClusterRole [#71](https://github.com/kubecube-io/KubeCube/pull/71)
- hide user password when login [#66](https://github.com/kubecube-io/KubeCube/pull/66)
- close response body after do audit middlewares [#55](https://github.com/kubecube-io/KubeCube/pull/55/files)
- fix hotplug result status error && fix proxy http and https in kubecube [#52](https://github.com/kubecube-io/KubeCube/pull/52)

## Dependencies

- hnc v0.8.0-kubecube.1.1
- nginx-ingress v0.46.0
- helm 3.5
- metrics-server v0.4.1
- elasticsearch 7.8
- kubecube-monitoring 15.4.8
- thanos 3.18.0
- logseer v1.0.0
- logagent v1.0.0
- kubecube-audit 1.1.0

# v1.0.3
## BugFix
- fix tenant namespace annotation

## Dependencies

- hnc v0.8.0-kubecube.1.1
- nginx-ingress v0.46.0
- helm 3.5
- metrics-server v0.4.1
- elasticsearch 7.8
- kubecube-monitoring 15.4.8
- thanos 3.18.0
- logseer v1.0.0
- logagent v1.0.0
- kubecube-audit 1.0.0

# V1.0.2

## BugFix

- `KubeCube:` fix the problem of resource quota webhook since conformance test

## Dependencies

- hnc v0.8.0-kubecube.1
- nginx-ingress v0.46.0
- helm 3.5
- metrics-server v0.4.1
- elasticsearch 7.8
- kubecube-monitoring 15.4.8
- thanos 3.18.0
- logseer v1.0.0
- logagent v1.0.0
- kubecube-audit 1.0.0

# V1.0.1

2021-8-19

## BugFix

- `KubeCube:`fix the bug that use old script to add member cluster
- `KubeCube:`fix delete cluster failed

## Dependencies

- hnc v0.8.0-kubecube.1
- nginx-ingress v0.46.0
- helm 3.5
- metrics-server v0.4.1
- elasticsearch 7.8
- kubecube-monitoring 15.4.8
- thanos 3.18.0
- logseer v1.0.0
- logagent v1.0.0
- kubecube-audit 1.0.0

# V1.0.0

2021-8-6

## Feature

- `Observability:`add control plane component monitoring
- `Observability:`add administrator alert configuration

## BugFix

- `KubeCube:`decouple ClusterInfo api from metric server
- `Warden:`fix hotplug {{.cluster}} injected error in the member cluster
- `Warden:`added configmap to record components status for fron

## Optimization

- `Warden:`optimize performance of warden informer
- `Warden:`optimize status in the hotplug manifest
- `KubeCube:`optimize performance of cluster controller

## Dependencies

- hnc v0.8.0-kubecube.1
- nginx-ingress v0.46.0
- helm 3.5
- metrics-server v0.4.1
- elasticsearch 7.8
- kubecube-monitoring 15.4.8
- thanos 3.18.0
- logseer v1.0.0
- logagent v1.0.0
- kubecube-audit 1.0.0

# V1.0.0-rc0

2021-7-16

## Feature

### Platform management

- Add account management
- Add tenant, project management, and support level-by-level transfer of permissions
- Support OpenAPI
- Add record the operation audit log, supporting KubeCube  and K8s API Server
- Support the component hotplug

### K8s cluster management

- Add permission management, based on K8s RBAC capability expansion
- Add K8s cluster management and resource synchronization between clusters
- Add tenant and namespace quota management

### K8s resource management

- Add workload management
- Add service and discovery management
- Add configuration management
- Add PVC management
- Add Yaml orchestration function

### Observable

- Add the prometheus monitoring function
- Add fail alarm function
- Add log collect and query function

### Online operation and maintenance tools

- Add terminal capabilities
- Provide K8s fault diagnosis tool

### Other non-functional


- Provide All-in-One lightweight deployment mode and provide high-availability deployment mode in production environment
- Provide usage documentation, link [kubecube.io](https://www.kubecube.io/)
- With single test and e2e test
- Conduct laboratory stability and performance tests

## Dependencies


- hnc v0.8.0-kubecube.1
- nginx-ingress v0.46.0
- helm 3.5
- metrics-server v0.4.1
- elasticsearch 7.8
- kubecube-monitoring 15.4.8
- thanos 3.18.0
- logseer v1.0.0
- logagent v1.0.0
- kubecube-audit 1.0.0-rc0
