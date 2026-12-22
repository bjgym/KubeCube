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

package cluster

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	clusterv1 "github.com/kubecube-io/kubecube/pkg/apis/cluster/v1"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/kubecube-io/kubecube/pkg/utils/env"
)

const (
	// credentialAdmin is reported for a cluster the pivot reaches with the
	// kubeconfig somebody pasted in: that cluster's own administrator.
	credentialAdmin = "admin"

	// credentialServiceAccount is reported for a cluster the pivot reaches with
	// a ServiceAccount token minted inside the cluster and limited to what the
	// platform's member-side role set allows.
	credentialServiceAccount = "serviceaccount"
)

// onboardMode is how a cluster came to be one of this platform's.
type onboardMode string

const (
	// onboardModePush is the pivot installing its own resources into the cluster.
	// It is the path that needs the cluster's administrator kubeconfig.
	onboardModePush onboardMode = constants.OnboardByPush

	// onboardModeRegister is the cluster's warden registering itself, leaving
	// nothing for the pivot to push.
	onboardModeRegister onboardMode = constants.OnboardByRegister

	// onboardModeUnknown is a Cluster object written before the annotation
	// existed, or by something that does not set it. The console has to say so
	// rather than guess, because the two paths differ in what the pivot holds.
	onboardModeUnknown onboardMode = ""
)

// onboardModeOf reads the mode off a Cluster object, and reports unknown when the
// annotation is missing or names something this version does not write.
func onboardModeOf(cluster clusterv1.Cluster) onboardMode {
	if cluster.Annotations == nil {
		return onboardModeUnknown
	}

	switch v := cluster.Annotations[constants.CubeOnboardAnnotation]; v {
	case constants.OnboardByPush:
		return onboardModePush
	case constants.OnboardByRegister:
		return onboardModeRegister
	default:
		return onboardModeUnknown
	}
}

// credentialKindOf answers what kind of credential the pivot holds for the
// cluster, which is the fact a reader of the console's cluster list most needs
// and the one the two paths differ on.
//
// It is derived from the mode rather than from the kubeconfig: the platform
// stores the kubeconfig and must not inspect a credential to describe it, and a
// mode that says "register" is exactly the statement that the installer replaced
// the admin credential with a ServiceAccount token.
func credentialKindOf(mode onboardMode) string {
	switch mode {
	case onboardModePush:
		return credentialAdmin
	case onboardModeRegister:
		return credentialServiceAccount
	default:
		return ""
	}
}

// stampOnboardMode writes the mode onto a Cluster object the platform is about
// to create. It is called by the two paths that create one, and it is the only
// writer: the annotation records what happened, so nothing rewrites it later.
func stampOnboardMode(cluster *clusterv1.Cluster, mode onboardMode) {
	if cluster.Annotations == nil {
		cluster.Annotations = make(map[string]string)
	}
	cluster.Annotations[constants.CubeOnboardAnnotation] = string(mode)
}

// pushOnboardAvailable reports whether this pivot may install its own resources
// into a cluster at all.
//
// WARDEN_REGISTER_MODE_ENABLE is a single switch for the whole platform, and it
// has exactly one meaning: with it on, the platform does not push. Asking for a
// push while it is on used to succeed at the API and then do nothing
// (deployResources returns before its first write), which is how a cluster ends
// up in `processing` for the rest of its life with no error anywhere. The
// request is refused instead, and the console is told which path to offer.
func pushOnboardAvailable() bool {
	return env.WardenRegisterModeEnable() != "true"
}

// onboardCapabilities is what the API tells the console about the paths this
// pivot offers. The console needs it before it renders the dialog rather than
// discovering it from a refusal: a form that offers a path which is not available
// collects a kubeconfig it will then throw away.
type onboardCapabilities struct {
	// PushAvailable is whether POST /clusters/add will do anything.
	PushAvailable bool `json:"pushAvailable"`

	// DefaultMode is the path a cluster onboarded from the console takes when
	// nobody says otherwise. It follows the platform's switch.
	DefaultMode string `json:"defaultMode"`

	// NamespaceGrainAvailable is whether this pivot accepts namespace-grain
	// members. It is always true: the grain's preflight verifies each
	// credential at admission, and the only platform state that would refuse
	// one (register mode) is already reported through DefaultMode.
	NamespaceGrainAvailable bool `json:"namespaceGrainAvailable"`
}

func capabilitiesOf() onboardCapabilities {
	if pushOnboardAvailable() {
		return onboardCapabilities{
			PushAvailable:           true,
			DefaultMode:             string(onboardModePush),
			NamespaceGrainAvailable: true,
		}
	}
	return onboardCapabilities{
		PushAvailable:           false,
		DefaultMode:             string(onboardModeRegister),
		NamespaceGrainAvailable: true,
	}
}

// transportMeta holds the connection facts a reader of the list needs and which
// the platform already knows: where the API server is, and whether the last
// heartbeat was recent.
//
// It exists as its own type so clusterMetaInfo stays the shape the console already
// reads; the fields are flattened into it in makeMetadataInfo.
type transportMeta struct {
	OnboardMode       string          `json:"onboardMode,omitempty"`
	CredentialKind    string          `json:"credentialKind,omitempty"`
	StatusReason      string          `json:"statusReason,omitempty"`
	PushOnboardReady  bool            `json:"pushOnboardAvailable"`
	CapabilityProfile *capabilityMeta `json:"capabilityProfile,omitempty"`
	CapabilityNotes   []string        `json:"capabilityNotes,omitempty"`

	// AccessScope and ManagedNamespace tell the console the membership grain:
	// which cluster tabs exist at all, and which single namespace a
	// namespace-grain member may operate on. Empty AccessScope is the
	// cluster-grain default every console predating the field understands.
	AccessScope      string `json:"accessScope,omitempty"`
	ManagedNamespace string `json:"managedNamespace,omitempty"`
	// VerifiedLevel is the namespace-grain capability ladder's lit layer;
	// empty for cluster-grain members.
	VerifiedLevel string `json:"verifiedLevel,omitempty"`
}

// capabilityMeta is the slice of the profile the console reads: the version
// a resolver needs, the timestamp that says how fresh it is, and the source
// that says how much to trust it. The full API surface stays on the CR — a
// console that wants it reads the object — because shipping every group's
// resource list on every page load is weight the page does not spend.
type capabilityMeta struct {
	ServerVersion *serverVersionMeta `json:"serverVersion,omitempty"`
	CollectedAt   string             `json:"collectedAt,omitempty"`
	Source        string             `json:"source,omitempty"`
}

type serverVersionMeta struct {
	Major      string `json:"major,omitempty"`
	Minor      string `json:"minor,omitempty"`
	GitVersion string `json:"gitVersion,omitempty"`
}

func metaOf(cluster clusterv1.Cluster) transportMeta {
	mode := onboardModeOf(cluster)
	t := transportMeta{
		OnboardMode:      string(mode),
		CredentialKind:   credentialKindOf(mode),
		StatusReason:     cluster.Status.Reason,
		PushOnboardReady: pushOnboardAvailable(),
		CapabilityNotes:  cluster.Status.CapabilityNotes,
		AccessScope:      string(cluster.Spec.AccessScope),
		ManagedNamespace: cluster.Spec.ManagedNamespace,
		VerifiedLevel:    string(cluster.Status.VerifiedLevel),
	}
	if p := cluster.Status.CapabilityProfile; p != nil {
		cp := &capabilityMeta{CollectedAt: "", Source: p.Source}
		if p.CollectedAt != nil {
			cp.CollectedAt = p.CollectedAt.Format("2006-01-02T15:04:05Z07:00")
		}
		if p.ServerVersion != nil {
			cp.ServerVersion = &serverVersionMeta{
				Major:      p.ServerVersion.Major,
				Minor:      p.ServerVersion.Minor,
				GitVersion: p.ServerVersion.GitVersion,
			}
		}
		t.CapabilityProfile = cp
	}
	return t
}

// objectMetaWithDisplayName is the metadata a newly created Cluster carries: the
// display name the console collects, stamped as the annotation every reader of
// the list resolves the name through.
//
// Without it a cluster created by the console is listed under its identifier,
// because makeMetadataInfo falls back to cluster.Name when the annotation is
// absent — which is what made the console's 集群名称 field write-only.
func objectMetaWithDisplayName(name, displayName string) metav1.ObjectMeta {
	meta := metav1.ObjectMeta{Name: name}
	if displayName = trimDisplayName(displayName); displayName != "" {
		meta.Annotations = map[string]string{constants.CubeCnAnnotation: displayName}
	}
	return meta
}

// trimDisplayName keeps a pasted name from carrying the whitespace that makes
// two clusters look identical in a table.
func trimDisplayName(v string) string {
	out := make([]rune, 0, len(v))
	space := false
	for _, r := range v {
		switch r {
		case ' ', '\t', '\n', '\r':
			space = true
		case '\u3000':
			space = true
		default:
			if space && len(out) > 0 {
				out = append(out, ' ')
			}
			space = false
			out = append(out, r)
		}
	}
	return string(out)
}
