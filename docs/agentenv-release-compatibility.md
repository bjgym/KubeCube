# AgentEnv release compatibility

This is a separate integration issue identified on workspace revision `3325f005`. The session sandbox changes preserve the existing release contracts and checks. No AgentEnv approval requirement is relaxed.

| Stage | AgentEnv caller | Control plane |
| --- | --- | --- |
| Non-Helm submission | [Release approval client](../../kubecube-agentenv/backend/pkg/platform/release_approval.go) requires a live session and sends Manual source, explicit targets and client evidence. | [Proposal handler](../pkg/apiserver/cubeapi/agent/changes.go) requires a verified sandbox change set and refuses caller-supplied targets or evidence. These requests cannot create a sandbox order. |
| Production execution | The client needs at least two non-requester approvals in production, a live source session and a current release plan. | A sealed sandbox request has one final decision and can survive the session. It cannot be used to satisfy the AgentEnv checks. |
| Helm receipt | The release client needs a RequestID to fetch and bind the change record. | [The Helm operation handler](../pkg/apiserver/cubeapi/agent/helm.go) has an Applied response with revision and name. That response has no RequestID. Verify the route used by the deployed release client. |

Before enabling a deployment that relies on this integration, exercise submission, receipt binding, approval and execution against its deployed versions for both release paths. Compare with the pre-upgrade behavior. The standalone package tests cover each side separately. They do not establish interoperability. A fix requires an agreed source of trustworthy release evidence and a receipt contract that preserves the production checks.
