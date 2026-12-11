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

package cluster

import (
	"fmt"
	"strings"

	"k8s.io/apimachinery/pkg/version"

	clusterv1 "github.com/kubecube-io/kubecube/pkg/apis/cluster/v1"
	"github.com/kubecube-io/kubecube/pkg/conversion"
)

// registrationGitVersion answers the git version a registration stated: the
// capability profile the warden collected, when it carries one. A registration
// without a profile answers empty and no check runs — the heartbeat path will
// supply the version on its first beat instead.
func registrationGitVersion(cluster *clusterv1.Cluster) string {
	if cluster.Status.CapabilityProfile == nil || cluster.Status.CapabilityProfile.ServerVersion == nil {
		return ""
	}
	return cluster.Status.CapabilityProfile.ServerVersion.GitVersion
}

// It answers from the version a caller can state at onboarding time: the
// pushed path has someone's git version in hand the moment a kubeconfig is
// carried, the register path has whatever the warden's registration stated.
// Neither path has any live discovery behind those statements yet — the full
// CapabilityProfile arrives with the warden's heartbeats — so the check reads
// the minor out of the git version string, and treats an empty or unreadable
// one as exactly what it is: nothing checked.
//
// The check never blocks. The window is a statement about evidence, and
// refusing an old cluster protects the statement at the cost of the user. What
// it does instead is make the record honest — a note lands in
// status.capabilityNotes, visible to the console and to anyone reading the
// object later — and the same note is returned so the onboarding response can
// carry it.
func checkVersionWindow(cluster *clusterv1.Cluster, gitVersion string) string {
	gitVersion = strings.TrimSpace(gitVersion)
	if gitVersion == "" {
		return ""
	}

	minor, err := conversion.MinorFromGitVersion(gitVersion)
	if err != nil {
		// Recorded rather than ignored: "we could not read a version out of
		// what the caller said" is itself a fact worth carrying.
		note := fmt.Sprintf("%s: could not read a minor out of version %q; the platform serves it from what it reports, but nothing about it is tested",
			conversion.WindowOutOfRange, gitVersion)
		cluster.Status.CapabilityNotes = append(cluster.Status.CapabilityNotes, note)
		return note
	}

	info := &version.Info{Major: "1", Minor: fmt.Sprintf("%d", minor)}
	out, span := conversion.DefaultVersionWindow.OutOfWindow(info)
	if !out {
		return ""
	}

	note := fmt.Sprintf("%s: kubernetes version %s sits outside the tested window %s; the platform serves it from what it reports, but it is smoke-tested rather than matrix-tested",
		conversion.WindowOutOfRange, gitVersion, span)
	cluster.Status.CapabilityNotes = append(cluster.Status.CapabilityNotes, note)
	return note
}
