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
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	clusterv1 "github.com/kubecube-io/kubecube/pkg/apis/cluster/v1"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

// A cluster's onboard mode is the only record of how it joined, and the console
// reports it and the credential the pivot holds from it. Guessing where the
// annotation is absent would tell a reader the platform holds an admin
// kubeconfig for a cluster whose warden registered itself.
func TestOnboardModeOf(t *testing.T) {
	tests := []struct {
		name        string
		annotations map[string]string
		want        onboardMode
		wantCred    string
	}{
		{
			name: "a cluster the pivot installed into",
			annotations: map[string]string{
				constants.CubeOnboardAnnotation: constants.OnboardByPush,
			},
			want:     onboardModePush,
			wantCred: credentialAdmin,
		},
		{
			name: "a cluster whose warden registered it",
			annotations: map[string]string{
				constants.CubeOnboardAnnotation: constants.OnboardByRegister,
			},
			want:     onboardModeRegister,
			wantCred: credentialServiceAccount,
		},
		{
			name:        "a record written before the annotation existed",
			annotations: nil,
			want:        onboardModeUnknown,
			wantCred:    "",
		},
		{
			name: "an annotation naming something nobody writes",
			annotations: map[string]string{
				constants.CubeOnboardAnnotation: "helm",
			},
			want:     onboardModeUnknown,
			wantCred: "",
		},
		{
			name: "another annotation is not a mode",
			annotations: map[string]string{
				constants.CubeCnAnnotation: "生产集群",
			},
			want:     onboardModeUnknown,
			wantCred: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cluster := clusterv1.Cluster{ObjectMeta: metav1.ObjectMeta{Name: "c1", Annotations: tt.annotations}}
			if got := onboardModeOf(cluster); got != tt.want {
				t.Errorf("onboardModeOf = %q, want %q", got, tt.want)
			}
			if got := credentialKindOf(onboardModeOf(cluster)); got != tt.wantCred {
				t.Errorf("credentialKindOf = %q, want %q", got, tt.wantCred)
			}
		})
	}
}

// The annotation is only ever written by the path that creates the object, so a
// mode stamped on an object that already carries annotations must not drop them.
func TestStampOnboardModeKeepsExistingAnnotations(t *testing.T) {
	cluster := &clusterv1.Cluster{ObjectMeta: metav1.ObjectMeta{
		Name: "c1",
		Annotations: map[string]string{
			constants.CubeCnAnnotation: "生产集群",
		},
	}}

	stampOnboardMode(cluster, onboardModePush)

	if got := cluster.Annotations[constants.CubeCnAnnotation]; got != "生产集群" {
		t.Errorf("the display name annotation was lost: %q", got)
	}
	if got := cluster.Annotations[constants.CubeOnboardAnnotation]; got != constants.OnboardByPush {
		t.Errorf("the mode annotation = %q, want %q", got, constants.OnboardByPush)
	}
}

func TestStampOnboardModeCreatesTheMap(t *testing.T) {
	cluster := &clusterv1.Cluster{ObjectMeta: metav1.ObjectMeta{Name: "c1"}}

	stampOnboardMode(cluster, onboardModeRegister)

	if cluster.Annotations == nil {
		t.Fatal("no annotation map was created")
	}
	if got := cluster.Annotations[constants.CubeOnboardAnnotation]; got != constants.OnboardByRegister {
		t.Errorf("the mode annotation = %q, want %q", got, constants.OnboardByRegister)
	}
}

// The console's name field used to reach the API and stop there, so every cluster
// it onboarded was listed under its identifier. The annotation is what the list
// resolves the display name through, which is why it is written on the object.
func TestObjectMetaWithDisplayName(t *testing.T) {
	tests := []struct {
		name        string
		displayName string
		want        string
		wantEmpty   bool
	}{
		{name: "a name is kept", displayName: "生产集群", want: "生产集群"},
		{name: "surrounding whitespace is trimmed", displayName: "  生产集群  ", want: "生产集群"},
		{name: "an inner run of spaces collapses", displayName: "生产   集群", want: "生产 集群"},
		{name: "a full-width space separates rather than survives", displayName: "生产\u3000集群", want: "生产 集群"},
		{name: "an empty name stamps nothing", displayName: "", wantEmpty: true},
		{name: "a whitespace-only name stamps nothing", displayName: "   ", wantEmpty: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			meta := objectMetaWithDisplayName("c1", tt.displayName)

			if meta.Name != "c1" {
				t.Fatalf("metadata.name = %q, want c1", meta.Name)
			}

			got, ok := meta.Annotations[constants.CubeCnAnnotation]
			if tt.wantEmpty {
				if ok {
					t.Errorf("an empty display name stamped %q", got)
				}
				return
			}
			if !ok {
				t.Fatal("no display name annotation was stamped")
			}
			if got != tt.want {
				t.Errorf("the display name annotation = %q, want %q", got, tt.want)
			}
		})
	}
}

// The switch is platform-wide, so the capability it advertises has to agree with
// what the endpoint does: an offer of push on a platform that refuses it is the
// defect this pair exists to prevent.
func TestCapabilitiesFollowTheSwitch(t *testing.T) {
	tests := []struct {
		name         string
		env          string
		wantPush     bool
		wantDefault  string
		wantUnsetEnv bool
	}{
		{name: "register mode on refuses push", env: "true", wantPush: false, wantDefault: string(onboardModeRegister)},
		{name: "register mode off offers push", env: "false", wantPush: true, wantDefault: string(onboardModePush)},
		{name: "an unset switch is not register mode", env: "", wantPush: true, wantDefault: string(onboardModePush), wantUnsetEnv: true},
		{name: "an unrecognised value is not register mode", env: "yes", wantPush: true, wantDefault: string(onboardModePush)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.wantUnsetEnv {
				t.Setenv("WARDEN_REGISTER_MODE_ENABLE", "")
			} else {
				t.Setenv("WARDEN_REGISTER_MODE_ENABLE", tt.env)
			}

			// pushOnboardAvailable caches nothing, so the two calls below read the
			// value the test just set.
			caps := capabilitiesOf()

			if caps.PushAvailable != tt.wantPush {
				t.Errorf("PushAvailable = %v, want %v", caps.PushAvailable, tt.wantPush)
			}
			if caps.DefaultMode != tt.wantDefault {
				t.Errorf("DefaultMode = %q, want %q", caps.DefaultMode, tt.wantDefault)
			}
			if got := pushOnboardAvailable(); got != tt.wantPush {
				t.Errorf("pushOnboardAvailable = %v, want %v", got, tt.wantPush)
			}
		})
	}
}

// The status reason is the only explanation the platform has for why a cluster is
// where it is, so the list has to carry it.
func TestMetaCarriesTheStatusReason(t *testing.T) {
	cluster := clusterv1.Cluster{
		ObjectMeta: metav1.ObjectMeta{
			Name:        "c1",
			Annotations: map[string]string{constants.CubeOnboardAnnotation: constants.OnboardByRegister},
		},
		Status: clusterv1.ClusterStatus{Reason: "cluster c1 disconnected"},
	}

	meta := metaOf(cluster)

	if meta.StatusReason != "cluster c1 disconnected" {
		t.Errorf("StatusReason = %q", meta.StatusReason)
	}
	if meta.OnboardMode != constants.OnboardByRegister {
		t.Errorf("OnboardMode = %q, want %q", meta.OnboardMode, constants.OnboardByRegister)
	}
	if meta.CredentialKind != credentialServiceAccount {
		t.Errorf("CredentialKind = %q, want %q", meta.CredentialKind, credentialServiceAccount)
	}
}

// A platform component reading clusters/info needs the membership grain to
// refuse work the grain does not host (agent environments need a cluster-grain
// member). The metadata answer must carry the fields from the Cluster spec.
func TestClusterMetaCarriesAccessScope(t *testing.T) {
	cluster := clusterv1.Cluster{
		ObjectMeta: metav1.ObjectMeta{Name: "c1", UID: "membership-a"},
		Spec: clusterv1.ClusterSpec{
			AccessScope:      clusterv1.NamespaceScope,
			ManagedNamespace: "gym",
		},
	}

	meta := makeMetadataInfo(cluster)

	if meta.RegistrationUID != "membership-a" {
		t.Fatal("registration identity missing")
	}
	if meta.AccessScope != string(clusterv1.NamespaceScope) || meta.ManagedNamespace != "gym" {
		t.Errorf("metadata access scope = %q / %q, want namespace / gym", meta.AccessScope, meta.ManagedNamespace)
	}
}
