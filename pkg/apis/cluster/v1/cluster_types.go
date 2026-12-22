/*
Copyright 2021 KubeCube Authors
SPDX-License-Identifier: LicenseRef-MITC

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

Claude Restriction: The Software, in whole or in part, may not be used,
directly or indirectly, by Claude or any Anthropic AI model, assistant, agent,
product, or service (including Claude, Claude Code, Claude.ai, and the
Anthropic API), including for training, fine-tuning, evaluation, inference,
code generation, or analysis. Any such use is expressly prohibited.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
*/

package v1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

type ClusterState string

const (
	// ClusterInitFailed happened when init cluster failed
	// generally when network error occurred
	ClusterInitFailed ClusterState = "initFailed"

	// ClusterReconnectedFailed happened when kubecube retry connect
	// with member cluster exceed, in that state, user can delete
	// cluster or reconnect manually
	ClusterReconnectedFailed ClusterState = "reconnectedFailed"

	// ClusterProcessing wait for cluster be taken over
	ClusterProcessing ClusterState = "processing"

	// ClusterDeleting means cluster is under deleting
	ClusterDeleting ClusterState = "deleting"

	// ClusterNormal represent cluster is healthy
	ClusterNormal ClusterState = "normal"

	// ClusterAbnormal represent cluster is unhealthy
	ClusterAbnormal ClusterState = "abnormal"
)

// ClusterSpec defines the desired state of Cluster
type ClusterSpec struct {
	// KubeConfig contains cluster raw kubeConfig
	KubeConfig []byte `json:"kubeconfig,omitempty"`

	// Kubernetes API Server endpoint. Example: https://10.10.0.1:6443
	KubernetesAPIEndpoint string `json:"kubernetesAPIEndpoint,omitempty"`

	// cluster is member or not
	IsMemberCluster bool `json:"isMemberCluster,omitempty"`

	// AccessScope decides what this membership owns. "cluster" (the empty
	// value's meaning, and today's only behavior) owns the whole cluster and
	// its credential must be able to write cluster-scoped objects. "namespace"
	// owns exactly one namespace of a cluster the platform does not manage:
	// the credential may hold no cluster-scoped verbs at all, and every
	// cluster-level operation is refused by design, not by failure.
	// +optional
	AccessScope ClusterAccessScope `json:"accessScope,omitempty"`

	// ManagedNamespace is the one namespace this member owns when AccessScope
	// is "namespace". It must exist on the member cluster and the credential
	// must hold full rights inside it; both are verified before the record is
	// accepted. Empty for every cluster-grain member.
	// +optional
	ManagedNamespace string `json:"managedNamespace,omitempty"`

	// describe cluster
	// +optional
	Description string `json:"description,omitempty"`

	// harbor address for cluster
	// +optional
	HarborAddr string `json:"harborAddr,omitempty"`

	// CNI the cluster used
	// +optional
	NetworkType string `json:"networkType,omitempty"`

	// let ingress gets a domain suffix
	// +optional
	IngressDomainSuffix string `json:"ingressDomainSuffix,omitempty"`

	// Is this cluster writable and if true then some resources such as workloads can be deployed on this cluster
	IsWritable bool `json:"isWritable"`
}

// ClusterStatus defines the observed state of Cluster
type ClusterStatus struct {
	State         *ClusterState `json:"state,omitempty"`
	Reason        string        `json:"reason,omitempty"`
	LastHeartbeat *metav1.Time  `json:"lastHeartbeat,omitempty"`

	// CapabilityProfile is what this cluster's own discovery answered when it
	// was last asked: the server version and the API surface it serves. It is
	// what version decisions about this cluster resolve against, and every
	// consumer must treat it as a snapshot with a timestamp rather than a
	// promise — the profile of a cluster that was upgraded since CollectedAt
	// is stale, and the staleness is visible.
	//
	// It is deliberately on the status: a profile describes what the cluster
	// answers, which is observed state, and both cube and the console read it
	// without owning it. The warden refreshes it with its heartbeats, so a
	// profile goes stale exactly when the heartbeats stop.
	//
	// +optional
	CapabilityProfile *CapabilityProfile `json:"capabilityProfile,omitempty"`

	// CapabilityNotes records facts about the profile that a reader needs in
	// order to trust it correctly. They are findings, not errors: a cluster
	// whose minor sits outside the platform's tested window is onboarded all
	// the same, and the note says so — `windowOutOfRange` — instead of the
	// record staying silent about what was and was not verified. Keep it
	// append-only at the collection sites that write it.
	//
	// +optional
	CapabilityNotes []string `json:"capabilityNotes,omitempty"`

	// Anchor is the identity triple this membership is pinned to, read with
	// the member's own credential so it is always observable. It is what makes
	// one (cluster, namespace) pair distinct from every other: the same
	// namespace name on another cluster, or the same name recreated in place,
	// carries a different anchor. Namespace-grain members verify it on every
	// heartbeat; cluster-grain members do not use it.
	//
	// +optional
	Anchor *MemberAnchor `json:"anchor,omitempty"`

	// VerifiedLevel records how far capability verification has gone for a
	// namespace-grain member. "recorded" means the membership exists and the
	// console may list it; "observed" means handshake, discovery and
	// namespace-scoped reads through the stored credential have been verified;
	// "operational" means the namespace-scoped agent is deployed and reporting.
	// A member that stops below "operational" is working and restricted, not
	// failed: restriction is expressed as an unlit layer, never as an error
	// state. Empty for cluster-grain members, whose capability verification is
	// the state machine above.
	//
	// +optional
	VerifiedLevel CapabilityLevel `json:"verifiedLevel,omitempty"`
}

// ClusterAccessScope is what one membership owns on its target cluster.
type ClusterAccessScope string

const (
	// ClusterScope is the whole cluster: the membership's credential must be
	// able to write cluster-scoped objects, because taking the cluster over
	// requires it.
	ClusterScope ClusterAccessScope = "cluster"

	// NamespaceScope is one namespace of a cluster the platform does not
	// manage: the membership's credential is expected to hold no verbs at
	// cluster scope, and the platform performs only namespace-scoped writes.
	NamespaceScope ClusterAccessScope = "namespace"
)

// CapabilityLevel is how far a namespace-grain membership has been verified.
type CapabilityLevel string

const (
	// LevelRecorded means the membership record exists and the console may
	// list and select it. Nothing about the credential has been proven yet.
	LevelRecorded CapabilityLevel = "recorded"

	// LevelObserved means the anchor was verified against the live namespace
	// and discovery answered, so capability profiling and namespace-scoped
	// reads through the proxy work. No member-side installation has happened.
	LevelObserved CapabilityLevel = "observed"

	// LevelOperational means the namespace-scoped agent is deployed in the
	// managed namespace and reporting heartbeats, so keep-alive, drift
	// detection and exec/log/metrics relay are live.
	LevelOperational CapabilityLevel = "operational"
)

// MemberAnchor is the identity a namespace-grain membership is pinned to.
//
// Every field is read with the member's own credential, which is why the
// triple is always observable no matter how restricted the credential is: the
// server URL comes from the kubeconfig itself, reading one's own namespace is
// allowed to any authenticated identity, and the ServiceAccount token's
// `kubernetes.io` claim names the namespace and the account uid.
type MemberAnchor struct {
	// ServerURL is the apiserver address the member's kubeconfig names.
	ServerURL string `json:"serverURL"`

	// NamespaceUID is the metadata.uid of the managed namespace. A namespace
	// deleted and recreated changes its uid while keeping its name, so a
	// heartbeat that reads a different uid than this one reports drift instead
	// of silently operating against a different namespace.
	NamespaceUID string `json:"namespaceUID"`

	// ServiceAccountUID is the uid of the identity the credential names, from
	// the token's `kubernetes.io` claim. A rotated credential keeps this
	// stable; a credential minted for another account changes it.
	ServiceAccountUID string `json:"serviceAccountUID"`
}

// CapabilityProfile is a snapshot of what one cluster's discovery answered.
//
// The APIs list is the discovery surface the resolver needs: which
// group/version pairs are served, which version each group prefers, and which
// resources those versions carry. Storing the raw discovery answer rather than
// a digest keeps the resolver a pure function of the record — a decision can be
// re-derived later without re-asking a cluster that may no longer answer.
type CapabilityProfile struct {
	// ServerVersion is the cluster's version.Info as discovery reports it,
	// e.g. major "1", minor "17", gitVersion "v1.17.17".
	// +optional
	ServerVersion *VersionInfo `json:"serverVersion,omitempty"`

	// APIs is one entry per group the cluster serves, in discovery's own
	// grouping. A group the cluster has removed does not appear, which is the
	// fact the resolver acts on.
	// +optional
	APIs []APIGroupProfile `json:"apis,omitempty"`

	// CollectedAt is when this snapshot was taken. An empty value means the
	// profile was never collected, which the resolver treats as "no profile".
	// +optional
	CollectedAt *metav1.Time `json:"collectedAt,omitempty"`

	// Source records how the snapshot was taken: "discovery" when the cluster
	// answered a live discovery call, "cached" when the answer came from the
	// client's discovery cache because a live call could not be made. A
	// profile whose source is "cached" is one upgrade window away from stale.
	// +optional
	Source string `json:"source,omitempty"`
}

// VersionInfo is the part of Kubernetes' own version.Info the resolver and the
// console need. It mirrors k8s.io/apimachinery/pkg/version.Info so the record
// does not depend on that package's struct layout, which is free to change.
type VersionInfo struct {
	Major      string `json:"major,omitempty"`
	Minor      string `json:"minor,omitempty"`
	GitVersion string `json:"gitVersion,omitempty"`
}

// APIGroupProfile is one group's served surface, exactly as discovery reported
// it at collection time.
type APIGroupProfile struct {
	// Name is the group's name, e.g. "batch"; the core legacy group is "".
	Name string `json:"name"`

	// PreferredVersion is the version the group itself declares preferred,
	// which is what Kubernetes answers when a client asks for the group
	// without naming a version.
	// +optional
	PreferredVersion string `json:"preferredVersion,omitempty"`

	// Versions is every version the group serves. The order is discovery's;
	// consumers must not read meaning into it.
	Versions []APIResourceProfile `json:"versions"`
}

// APIResourceProfile is one version's resource surface within its group.
type APIResourceProfile struct {
	// Version the resources belong to, e.g. "v1" or "v1beta1".
	Version string `json:"version"`

	// Resources is one entry per resource this version serves, as
	// `plural` plus the Kind it maps to and the verbs it allows. The Kind is
	// what the resolver matches on; the verbs are what a caller can do.
	// +optional
	Resources []APIResourceInfo `json:"resources,omitempty"`
}

// APIResourceInfo is one resource as discovery reported it.
type APIResourceInfo struct {
	// Name is the resource's plural, e.g. "cronjobs".
	Name string `json:"name"`

	// Kind is the object kind this resource carries, e.g. "CronJob".
	Kind string `json:"kind"`

	// Verbs are the operations the server allows on this resource.
	// +optional
	Verbs []string `json:"verbs,omitempty"`
}

//+kubebuilder:object:root=true
//+kubebuilder:subresource:status
//+kubebuilder:resource:categories="cluster",scope="Cluster"
//+kubebuilder:printcolumn:name="State",type="string",JSONPath=".status.state"

// Cluster is the Schema for the clusters API
type Cluster struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   ClusterSpec   `json:"spec,omitempty"`
	Status ClusterStatus `json:"status,omitempty"`
}

//+kubebuilder:object:root=true

// ClusterList contains a list of Cluster
type ClusterList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []Cluster `json:"items"`
}

func init() {
	SchemeBuilder.Register(&Cluster{}, &ClusterList{})
}
