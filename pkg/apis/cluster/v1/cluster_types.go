/*
Copyright 2021 KubeCube Authors

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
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
