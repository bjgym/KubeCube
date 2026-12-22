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

// Package agentgrain holds the storage and address rules for the agent feature
// on a namespace-grain member.
//
// A namespace-grain member owns one namespace of a cluster the platform does not
// manage (for example sit-98's gym). The agent CRDs live on the pivot, where a
// namespaced object needs a pivot namespace. gym does not exist there, and two
// members may both own a namespace called gym, so the member namespace is never
// used directly as the pivot namespace. Instead every (cluster, member
// namespace) pair gets a deterministic, collision-free storage namespace
// derived from the cluster's UID and the member namespace.
//
// Cluster-grain members keep the existing layout: the member namespace is the
// pivot namespace, and no synthetic namespace is involved. That compatibility is
// why the address resolution is explicit about whether a member is grain.
package agentgrain

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	clusterv1 "github.com/kubecube-io/kubecube/pkg/apis/cluster/v1"
	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/multicluster"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

const (
	// StorageNamespacePrefix marks every synthetic pivot namespace this package
	// creates. The label, not the name, is the authority; the prefix makes an
	// unexpected namespace easier to recognise in an operator's kubectl output.
	StorageNamespacePrefix = "kubecube-agent-"

	// storageHashBytes is how many SHA-256 bytes feed the storage namespace name.
	// Twenty hex characters make an accidental collision negligible while
	// keeping the name comfortably below the 63-character DNS label limit.
	storageHashBytes = 10
)

// Address is one workspace's logical and pivot-storage address.
//
// Cluster and MemberNamespace are the semantics the console and API use. For a
// cluster-grain member StorageNamespace equals MemberNamespace; for a
// namespace-grain member it is derived from ClusterUID and MemberNamespace.
type Address struct {
	Cluster          string
	ClusterUID       string
	MemberNamespace  string
	StorageNamespace string
	Grain            bool
}

// grainTools is the complete tool set a namespace-grain session may hold.
//
// The list is a strict subset of the readonly default. It contains the session
// reads, the group reads and the resource reads that run on the stored member
// credential. It deliberately omits:
//
//   - every sandbox write, propose_change and the modification request tools:
//     a grain has no sandbox namespace and the platform does not install a
//     member-side webhook for one;
//   - validate_change: its handler requires a sandbox session, so on a readonly
//     grain session it could never succeed;
//   - request_permission and the receipt tools: permission requests and
//     approvals are not supported for a grain workspace in this version, and
//     offering a tool whose route is disabled would be a clickable dead end.
var grainTools = []appv1.ToolName{
	appv1.ToolListGroupResources,
	appv1.ToolListPermissions,
	appv1.ToolDescribeGroup,
	appv1.ToolGetResource,
	appv1.ToolGetEvents,
	appv1.ToolGetLogs,
	appv1.ToolRenderMember,
	appv1.ToolListChartVersions,
	appv1.ToolAgentEnvironment,
}

// GrainSessionTools returns a fresh copy of the tool set a readonly
// namespace-grain session may carry. Callers mutate the returned slice, so it
// is never the package's own backing array.
func GrainSessionTools() []appv1.ToolName {
	out := make([]appv1.ToolName, len(grainTools))
	copy(out, grainTools)
	return out
}

// GrainSessionToolAllowed reports whether one tool may appear on a
// namespace-grain session.
func GrainSessionToolAllowed(tool appv1.ToolName) bool {
	for _, allowed := range grainTools {
		if tool == allowed {
			return true
		}
	}
	return false
}

// GrainDisallowedTools names the tools in a requested list that a grain session
// may not hold, in the order the caller wrote them. It is used by the human API
// and the controller so both refuse the same list with the same names.
func GrainDisallowedTools(tools []appv1.ToolName) []appv1.ToolName {
	var out []appv1.ToolName
	for _, tool := range tools {
		if !GrainSessionToolAllowed(tool) {
			out = append(out, tool)
		}
	}
	return out
}

// IsStorageNamespace reports whether a namespace is agent storage created for a
// namespace-grain member. The label is the authority: a name alone could be
// forged by a user, and treating that name as infrastructure would let a user's
// namespace disappear from the console.
func IsStorageNamespace(obj metav1.Object) bool {
	if obj == nil {
		return false
	}
	return obj.GetLabels()[constants.AgentStorageLabel] == "true"
}

// StorageNamespaceNames lists the pivot namespaces that currently hold agent
// storage. Platform-wide lists of agent objects use it to keep a grain
// workspace's internal records out of an ordinary queue: those records are
// addressed through their own workspace, not through the synthetic namespace.
func StorageNamespaceNames(ctx context.Context, pivot client.Client) (map[string]bool, error) {
	if pivot == nil {
		return nil, fmt.Errorf("the platform's own cluster client is not available")
	}
	list := &corev1.NamespaceList{}
	if err := pivot.List(ctx, list, client.MatchingLabels{constants.AgentStorageLabel: "true"}); err != nil {
		return nil, err
	}
	names := make(map[string]bool, len(list.Items))
	for i := range list.Items {
		names[list.Items[i].Name] = true
	}
	return names, nil
}

// GrainIdentity reads the current identity of a namespace-grain cluster from the
// runtime cluster manager.
//
// It reads the unfiltered cluster list on purpose, matching
// multicluster.NamespaceGrainOf: a member whose heartbeat has stopped is still
// the member whose stored objects must be addressed, and refusing to resolve its
// storage because of health would make an outage look like deleted data. A
// cluster that is not namespace-grain returns ok=false. An empty UID is an
// error for a grain, because the storage key would otherwise be guessable from a
// reusable name.
func GrainIdentity(cluster string) (uid, managedNamespace string, ok bool, err error) {
	if cluster == "" || !clients.Ready() {
		return "", "", false, nil
	}
	mgr := multicluster.Interface()
	if mgr == nil {
		return "", "", false, nil
	}
	for _, internal := range mgr.ListClustersByType(multicluster.AllCluster) {
		if internal == nil || internal.Name != cluster || internal.RawCluster == nil {
			continue
		}
		spec := internal.RawCluster.Spec
		if spec.AccessScope != clusterv1.NamespaceScope || spec.ManagedNamespace == "" {
			return "", "", false, nil
		}
		if internal.RawCluster.UID == "" {
			return "", spec.ManagedNamespace, true, fmt.Errorf(
				"cluster %q is namespace-grain but has no UID, so its agent storage cannot be addressed", cluster)
		}
		return string(internal.RawCluster.UID), spec.ManagedNamespace, true, nil
	}
	return "", "", false, nil
}

// GrainManagedNamespace reports whether a cluster is namespace-grain and which
// namespace it manages, without requiring the cluster UID.
func GrainManagedNamespace(cluster string) (string, bool) {
	if cluster == "" || !clients.Ready() {
		return "", false
	}
	mgr := multicluster.Interface()
	if mgr == nil {
		return "", false
	}
	for _, internal := range mgr.ListClustersByType(multicluster.AllCluster) {
		if internal == nil || internal.Name != cluster || internal.RawCluster == nil {
			continue
		}
		spec := internal.RawCluster.Spec
		if spec.AccessScope != clusterv1.NamespaceScope || spec.ManagedNamespace == "" {
			return "", false
		}
		return spec.ManagedNamespace, true
	}
	return "", false
}

// StorageNamespaceFor derives the pivot storage namespace for one grain
// (cluster UID, member namespace) pair. It is exported for tests and for the
// cluster controller's cleanup path.
func StorageNamespaceFor(clusterUID, memberNamespace string) string {
	sum := sha256.Sum256([]byte(clusterUID + "\x00" + memberNamespace))
	return StorageNamespacePrefix + hex.EncodeToString(sum[:storageHashBytes])
}

// Resolve maps a logical (cluster, member namespace) address to its pivot
// storage address.
//
// A cluster-grain member keeps the existing layout: storage is the member
// namespace. A namespace-grain member only accepts its one managed namespace;
// any other target is refused rather than silently mapped. A grain without a
// cluster UID or with a target other than its managed namespace is an error, so
// the caller fails closed instead of writing into a namespace it guessed.
func Resolve(cluster, memberNamespace string) (Address, error) {
	if memberNamespace == "" {
		return Address{}, fmt.Errorf("no member namespace was given, so the agent workspace has no address")
	}
	if cluster == "" {
		return Address{MemberNamespace: memberNamespace, StorageNamespace: memberNamespace}, nil
	}
	uid, managed, grain, err := GrainIdentity(cluster)
	if err != nil {
		return Address{}, err
	}
	if !grain {
		return Address{
			Cluster:          cluster,
			MemberNamespace:  memberNamespace,
			StorageNamespace: memberNamespace,
		}, nil
	}
	if memberNamespace != managed {
		return Address{}, fmt.Errorf(
			"cluster %q is namespace-grain and manages only namespace %q, not %q", cluster, managed, memberNamespace)
	}
	return Address{
		Cluster:          cluster,
		ClusterUID:       uid,
		MemberNamespace:  memberNamespace,
		StorageNamespace: StorageNamespaceFor(uid, memberNamespace),
		Grain:            true,
	}, nil
}

// TargetNamespaceOf reads the logical member namespace an agent object belongs
// to.
//
// Cluster-grain objects keep using metadata.namespace, exactly as before. A
// namespace-grain object records its member namespace in an annotation, because
// its metadata.namespace is the synthetic storage namespace. If a grain object is
// missing that annotation the answer is an error: falling back to the storage
// namespace would point member reads at a namespace that does not exist there.
func TargetNamespaceOf(obj metav1.Object, cluster string) (string, error) {
	if obj == nil {
		return "", fmt.Errorf("no agent object was given, so its member namespace cannot be read")
	}
	managed, grain := GrainManagedNamespace(cluster)
	if grain {
		target := obj.GetAnnotations()[constants.AgentMemberNamespaceAnnotation]
		if target == "" {
			return "", fmt.Errorf("the namespace-grain agent object %s/%s carries no %s annotation",
				obj.GetNamespace(), obj.GetName(), constants.AgentMemberNamespaceAnnotation)
		}
		if target != managed {
			return "", fmt.Errorf(
				"the namespace-grain agent object %s/%s names member namespace %q, and cluster %q manages only %q",
				obj.GetNamespace(), obj.GetName(), target, cluster, managed)
		}
		return target, nil
	}
	// A cluster-grain object keeps the existing layout: its namespace is the
	// member namespace. An annotation is ignored here so a user-supplied
	// annotation can never redirect a normal-cluster read to another namespace.
	return obj.GetNamespace(), nil
}

// TargetNamespaceOfGroup is TargetNamespaceOf for a ResourceGroup.
func TargetNamespaceOfGroup(group *appv1.ResourceGroup) (string, error) {
	if group == nil {
		return "", fmt.Errorf("no resource group was given")
	}
	return TargetNamespaceOf(group, group.Spec.Cluster)
}

// TargetNamespaceOfSession is TargetNamespaceOf for an AgentSession.
func TargetNamespaceOfSession(session *appv1.AgentSession) (string, error) {
	if session == nil {
		return "", fmt.Errorf("no agent session was given")
	}
	return TargetNamespaceOf(session, session.Spec.GroupRef.Cluster)
}

// IsGrainGroup reports whether a group belongs to a namespace-grain member. The
// annotation is authoritative for objects this feature wrote; the runtime check
// keeps a directly-created object from being read as cluster-grain.
func IsGrainGroup(group *appv1.ResourceGroup) bool {
	if group == nil {
		return false
	}
	if group.Annotations[constants.AgentMemberNamespaceAnnotation] != "" {
		return true
	}
	_, grain := GrainManagedNamespace(group.Spec.Cluster)
	return grain
}

// ApplyAddress stamps the logical address on a pivot agent object. It is a
// no-op for cluster-grain objects, which keeps their existing metadata untouched.
func ApplyAddress(obj metav1.Object, addr Address) {
	if obj == nil || !addr.Grain {
		return
	}
	annotations := obj.GetAnnotations()
	if annotations == nil {
		annotations = make(map[string]string, 2)
	}
	annotations[constants.AgentClusterAnnotation] = addr.Cluster
	annotations[constants.AgentMemberNamespaceAnnotation] = addr.MemberNamespace
	obj.SetAnnotations(annotations)
}

// StripAddressAnnotations removes the internal address annotations before an
// object is presented on the human API. The API and console address a grain
// workspace by cluster and member namespace, not by pivot storage details.
func StripAddressAnnotations(obj metav1.Object) {
	if obj == nil {
		return
	}
	annotations := obj.GetAnnotations()
	if annotations == nil {
		return
	}
	delete(annotations, constants.AgentClusterAnnotation)
	delete(annotations, constants.AgentMemberNamespaceAnnotation)
	if len(annotations) == 0 {
		obj.SetAnnotations(nil)
	}
}

// EnsureStorageNamespace makes sure the synthetic pivot namespace for a grain
// address exists and is ours.
//
// Creation is idempotent. A pre-existing namespace with the derived name that
// does not carry the storage label is refused rather than adopted: otherwise a
// user who created a namespace with that name could have it reclassified as
// infrastructure, or the agent objects could be written into somebody's space.
// The namespace is owned by the Cluster object, so deleting the cluster garbage
// collects its agent storage; the namespace carries no tenant/project owner
// label and is excluded from the space selectors and onboarding.
func EnsureStorageNamespace(ctx context.Context, pivot client.Client, addr Address) error {
	if !addr.Grain {
		return nil
	}
	if pivot == nil {
		return fmt.Errorf("the platform's own cluster client is not available, so agent storage cannot be prepared")
	}
	if addr.Cluster == "" || addr.ClusterUID == "" || addr.MemberNamespace == "" ||
		addr.StorageNamespace == "" || !strings.HasPrefix(addr.StorageNamespace, StorageNamespacePrefix) {
		return fmt.Errorf("the namespace-grain address %+v is incomplete", addr)
	}

	key := types.NamespacedName{Name: addr.StorageNamespace}
	existing := &corev1.Namespace{}
	err := pivot.Get(ctx, key, existing)
	switch {
	case err == nil:
		return validateStorageNamespace(existing, addr)
	case !apierrors.IsNotFound(err):
		return fmt.Errorf("reading the pivot agent storage namespace %q: %w", addr.StorageNamespace, err)
	}

	created := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name: addr.StorageNamespace,
			Labels: map[string]string{
				constants.AgentStorageLabel: "true",
			},
			Annotations: map[string]string{
				constants.AgentClusterAnnotation:         addr.Cluster,
				constants.AgentMemberNamespaceAnnotation: addr.MemberNamespace,
			},
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: clusterv1.GroupVersion.String(),
				Kind:       "Cluster",
				Name:       addr.Cluster,
				UID:        types.UID(addr.ClusterUID),
			}},
		},
	}
	if err := pivot.Create(ctx, created); err != nil {
		if !apierrors.IsAlreadyExists(err) {
			return fmt.Errorf("creating the pivot agent storage namespace %q: %w", addr.StorageNamespace, err)
		}
		existing = &corev1.Namespace{}
		if getErr := pivot.Get(ctx, key, existing); getErr != nil {
			return fmt.Errorf("reading the pivot agent storage namespace %q after a create race: %w", addr.StorageNamespace, getErr)
		}
		return validateStorageNamespace(existing, addr)
	}
	return nil
}

func validateStorageNamespace(ns *corev1.Namespace, addr Address) error {
	if ns == nil || !IsStorageNamespace(ns) {
		return fmt.Errorf(
			"the pivot namespace %q already exists and is not agent storage; refusing to reuse it", addr.StorageNamespace)
	}
	annotations := ns.GetAnnotations()
	if annotations[constants.AgentClusterAnnotation] != addr.Cluster ||
		annotations[constants.AgentMemberNamespaceAnnotation] != addr.MemberNamespace {
		return fmt.Errorf(
			"the pivot agent storage namespace %q belongs to another cluster or member namespace; refusing to reuse it",
			addr.StorageNamespace)
	}
	return nil
}
