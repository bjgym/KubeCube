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

package sandbox

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"

	core "k8s.io/api/core/v1"
	network "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	u "k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/intstr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	app "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/permission"
	"github.com/kubecube-io/kubecube/pkg/resourcegroup"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/kubecube-io/kubecube/pkg/utils/env"
)

const (
	Initialized      = "ReplicasInitialized"
	ReplicaSelection = "kubecube.io/sandbox-replica-uids"
	ReplicaOwner     = "kubecube.io/replica-session"
	Takeover         = "kubecube.io/sandbox-takeover"
)

var BusinessKinds = []schema.GroupVersionKind{
	{Version: "v1", Kind: "ConfigMap"}, {Version: "v1", Kind: "Service"},
	{Group: "apps", Version: "v1", Kind: "Deployment"}, {Group: "apps", Version: "v1", Kind: "StatefulSet"},
}

type Replica struct {
	Source   app.TargetObject `json:"source"`
	Version  string           `json:"version"`
	Notes    []string         `json:"notes,omitempty"`
	Blocked  string           `json:"blocked,omitempty"`
	Original *u.Unstructured  `json:"original,omitempty"`
	Initial  *u.Unstructured  `json:"initial,omitempty"`
}
type Baseline struct {
	SessionUID   string
	NamespaceUID string
	GroupUID     string
	Items        []Replica
}

func BusinessObject(obj *u.Unstructured) bool {
	for _, kind := range BusinessKinds {
		if obj.GroupVersionKind() == kind {
			return obj.GetName() != "" && (kind.Kind != "ConfigMap" || (obj.GetName() != constants.SandboxLockName && obj.GetName() != "kube-root-ca.crt" && !strings.HasPrefix(obj.GetName(), "change-") && obj.GetLabels()[ChangeSetLabel] == ""))
		}
	}
	return false
}

// NetworkPolicy objects alone cannot demonstrate that a CNI enforces
// isolation. Only admit members whose operators have verified that boundary.
func IsolationAvailable(cluster string) bool {
	if cluster == "" || strings.EqualFold(os.Getenv("MCP_SANDBOX_ALLOW_EGRESS"), "true") {
		return false
	}
	for _, v := range strings.Split(os.Getenv("MCP_SANDBOX_ISOLATED_CLUSTERS"), ",") {
		if strings.TrimSpace(v) == cluster {
			return true
		}
	}
	return false
}

func Registries() []string {
	var out []string
	for _, s := range strings.Split(os.Getenv("MCP_SANDBOX_ALLOWED_REGISTRIES"), ",") {
		if r := strings.TrimSpace(s); r != "" {
			out = append(out, r)
		}
	}
	return out
}

// Copy only scalar tuning values. Opaque configuration, endpoints and credentials
// require an explicit test substitute and never become editable production fields.
var tuningKey = regexp.MustCompile("(?i)^(?:[A-Z0-9]+[_.-])*(?:timeout|timeout_ms|timeout_seconds|retries|limit|port|enabled|log_level|level|workers|interval|delay|size|count|rate|concurrency)$")
var tuningValue = regexp.MustCompile("(?i)^(?:[0-9]{1,9}(?:[.][0-9]+)?(?:ms|s|m|h|mi|gi)?|true|false|trace|debug|info|warn|error)$")

func SafeSetting(key, value string) bool {
	return tuningKey.MatchString(key) && tuningValue.MatchString(value)
}

func restrict(m map[string]interface{}, fields ...string) {
	keep := map[string]bool{}
	for _, k := range fields {
		keep[k] = true
	}
	for k := range m {
		if !keep[k] {
			delete(m, k)
		}
	}
}
func fields(m map[string]interface{}, key string) map[string]interface{} {
	v, _ := m[key].(map[string]interface{})
	return v
}
func entries(m map[string]interface{}, key string) []interface{} {
	v, _ := m[key].([]interface{})
	return v
}

// PrepareReplica builds a pod template without forwarding annotations, volume
// drivers or service account references.
func PrepareReplica(source *u.Unstructured, namespace string) (Replica, []string) {
	r := Replica{Source: app.TargetObject{UID: string(source.GetUID()), APIVersion: source.GetAPIVersion(), Kind: source.GetKind(), Name: source.GetName(), Namespace: source.GetNamespace()}, Version: source.GetResourceVersion()}
	if !BusinessObject(source) || len(source.GetOwnerReferences()) > 0 || source.GetDeletionTimestamp() != nil {
		r.Blocked = "unsupported or controller-owned resource"
		return r, nil
	}
	obj, _ := Sanitize(source)
	obj.SetNamespace(namespace)
	obj.SetAnnotations(nil)
	restrict(obj.Object, "apiVersion", "kind", "metadata", "data", "spec")
	restrict(fields(obj.Object, "metadata"), "name", "namespace", "labels")
	r.Initial = obj
	spec := fields(obj.Object, "spec")
	var deps []string
	switch obj.GetKind() {
	case "ConfigMap":
		data := fields(obj.Object, "data")
		for k, val := range data {
			v, _ := val.(string)
			if !SafeSetting(k, v) {
				delete(data, k)
				r.Notes = append(r.Notes, "omitted non-tuning configuration")
			}
		}
		if len(data) == 0 {
			r.Blocked = "no safe configuration values"
		}
	case "Service":
		if len(fields(spec, "selector")) == 0 {
			r.Blocked = "service has no internal selector"
			break
		}
		restrict(spec, "selector", "ports")
		spec["type"] = "ClusterIP"
		r.Notes = append(r.Notes, "internal service only")
	case "Deployment", "StatefulSet":
		if len(entries(spec, "volumeClaimTemplates")) > 0 {
			r.Blocked = "persistent storage needs a test substitute"
			break
		}
		restrict(spec, "selector", "template", "replicas", "serviceName")
		if name, ok := spec["serviceName"].(string); ok && name != "" {
			deps = append(deps, "Service/"+name)
		}
		template := fields(spec, "template")
		restrict(fields(template, "metadata"), "labels")
		pod := fields(template, "spec")
		if pod == nil {
			r.Blocked = "missing pod template"
			break
		}
		restrict(pod, "containers", "initContainers", "volumes")
		pod["automountServiceAccountToken"] = false
		pod["enableServiceLinks"] = false
		pod["securityContext"] = map[string]interface{}{"runAsNonRoot": true, "seccompProfile": map[string]interface{}{"type": "RuntimeDefault"}}
		for _, v := range entries(pod, "volumes") {
			vol, _ := v.(map[string]interface{})
			if cm := fields(vol, "configMap"); cm != nil {
				deps = append(deps, fmt.Sprint(cm["name"]))
				for _, v := range entries(cm, "items") {
					item, _ := v.(map[string]interface{})
					deps = append(deps, fmt.Sprint(cm["name"], "/", item["key"]))
				}
			} else if fields(vol, "emptyDir") == nil {
				r.Blocked = "volume requires isolated test data"
			}
		}
		for _, field := range []string{"containers", "initContainers"} {
			for _, item := range entries(pod, field) {
				container, _ := item.(map[string]interface{})
				if container == nil {
					r.Blocked = "invalid container"
					continue
				}
				if len(entries(container, "command"))+len(entries(container, "args")) > 0 {
					r.Blocked = "custom command needs a safe test substitute"
				}
				restrict(container, "name", "image", "resources", "env", "envFrom", "ports", "volumeMounts")
				container["securityContext"] = map[string]interface{}{"allowPrivilegeEscalation": false, "capabilities": map[string]interface{}{"drop": []interface{}{"ALL"}}}
				for _, port := range entries(container, "ports") {
					m, _ := port.(map[string]interface{})
					delete(m, "hostPort")
					delete(m, "hostIP")
				}
				for _, ref := range entries(container, "envFrom") {
					m, _ := ref.(map[string]interface{})
					if cm := fields(m, "configMapRef"); cm != nil {
						deps = append(deps, fmt.Sprint(cm["name"]))
					} else {
						r.Blocked = "environment requires test credentials"
					}
				}
				for _, item := range entries(container, "env") {
					e, _ := item.(map[string]interface{})
					if cm := fields(fields(e, "valueFrom"), "configMapKeyRef"); cm != nil {
						deps = append(deps, fmt.Sprint(cm["name"], "/", cm["key"]))
						continue
					}
					if e["valueFrom"] != nil {
						r.Blocked = "environment reference needs a test substitute"
						continue
					}
					if !SafeSetting(fmt.Sprint(e["name"]), fmt.Sprint(e["value"])) {
						e["value"] = ""
						r.Notes = append(r.Notes, "cleared non-tuning environment value")
					}
				}
			}
		}
		r.Notes = append(r.Notes, "one replica, no workload credentials")
	}
	if r.Blocked != "" {
		r.Initial = nil
		return r, nil
	}
	r.Original = obj.DeepCopy()
	r.Original.SetNamespace(source.GetNamespace())
	if obj.GetKind() == "Deployment" || obj.GetKind() == "StatefulSet" {
		spec["replicas"] = int64(1)
	}
	return r, deps
}

func allowedSource(g *app.ResourceGroup, o *u.Unstructured) bool {
	if permission.KindPolicyOf(g.Spec.Scope).Refuses(o.GroupVersionKind()) {
		return false
	}
	matches := func(ref app.TargetObject) bool {
		return ref.UID == string(o.GetUID()) && ref.Name == o.GetName() && ref.Kind == o.GetKind() && (ref.APIVersion == "" || ref.APIVersion == o.GetAPIVersion()) && (ref.Namespace == "" || ref.Namespace == o.GetNamespace())
	}
	for _, t := range g.Spec.Scope.DeniedObjects {
		if matches(t) {
			return false
		}
	}
	for _, t := range g.Spec.Scope.AllowedObjects {
		if matches(t) {
			return true
		}
	}
	return len(g.Spec.Scope.AllowedObjects) == 0
}

func Plan(ctx context.Context, member client.Client, g *app.ResourceGroup, s *app.AgentSession, namespace string) ([]Replica, error) {
	if g == nil || g.UID == "" || string(g.UID) != s.Spec.GroupRef.UID || g.DeletionTimestamp != nil {
		return nil, fmt.Errorf("invalid resource group")
	}
	if !IsolationAvailable(g.Spec.Cluster) {
		return nil, fmt.Errorf("sandbox network and runtime isolation is not verified for this cluster")
	}
	var items []Replica
	dependencies := map[string][]string{}
	depsByName := map[string]string{}
	for _, gvk := range BusinessKinds {
		list := &u.UnstructuredList{}
		list.SetGroupVersionKind(gvk.GroupVersion().WithKind(gvk.Kind + "List"))
		if err := member.List(ctx, list, client.InNamespace(g.Namespace), client.MatchingLabels{resourcegroup.Label: string(g.UID)}); err != nil {
			return nil, err
		}
		for i := range list.Items {
			o := &list.Items[i]
			o.SetGroupVersionKind(gvk)
			if !allowedSource(g, o) || !permission.CanDelegateSessionObject(ctx, s.Spec.Owner.User, g.Spec.Cluster, g.Namespace, gvk, o.GetName(), "get") {
				continue
			}
			r, deps := PrepareReplica(o, namespace)
			if r.Initial != nil {
				if err := CheckBusiness(r.Initial, namespace); err != nil {
					r.Blocked = err.Error()
					r.Initial = nil
				}
			}
			if r.Initial != nil {
				if violations := (Policy{Namespace: namespace, AllowedRegistries: Registries()}).Check([]u.Unstructured{*r.Initial}); len(violations) > 0 {
					r.Blocked = violations[0].Reason
					r.Initial = nil
				}
			}
			items = append(items, r)
			dependencies[r.Source.UID] = deps
			if r.Blocked == "" {
				if gvk.Kind == "Service" {
					depsByName["Service/"+o.GetName()] = r.Source.UID
				}
				if gvk.Kind == "ConfigMap" {
					depsByName[o.GetName()] = r.Source.UID
					for k := range fields(r.Initial.Object, "data") {
						depsByName[o.GetName()+"/"+k] = r.Source.UID
					}
				}
			}
		}
	}
	sort.Slice(items, func(i, j int) bool {
		return items[i].Source.Kind+"/"+items[i].Source.Name < items[j].Source.Kind+"/"+items[j].Source.Name
	})
	selected := map[string]bool{}
	raw := s.Annotations[ReplicaSelection]
	if raw != "" && raw != "*" {
		for _, uid := range strings.Split(raw, ",") {
			selected[uid] = true
		}
	}
	for i := range items {
		r := &items[i]
		for _, name := range dependencies[r.Source.UID] {
			id := depsByName[name]
			if id == "" {
				r.Blocked = "missing or unsafe service or configuration dependency"
				r.Initial = nil
				break
			}
			if selected[r.Source.UID] {
				selected[id] = true
			}
		}
	}
	if len(selected) > 0 {
		var filtered []Replica
		for _, r := range items {
			if selected[r.Source.UID] {
				filtered = append(filtered, r)
				delete(selected, r.Source.UID)
			}
		}
		if len(selected) != 0 {
			return nil, fmt.Errorf("selected replica source no longer available")
		}
		items = filtered
	}
	return items, nil
}

func BaselineKey(s *app.AgentSession) client.ObjectKey {
	return client.ObjectKey{Namespace: env.CubeNamespace(), Name: "sandbox-base-" + string(s.UID)}
}

func LoadBaseline(ctx context.Context, pivot client.Client, s *app.AgentSession) (*Baseline, error) {
	obj := &core.Secret{}
	if err := pivot.Get(ctx, BaselineKey(s), obj); err != nil {
		return nil, err
	}
	b := &Baseline{}
	if obj.Immutable == nil || !*obj.Immutable || json.Unmarshal(obj.Data["baseline"], b) != nil || b.SessionUID != string(s.UID) || b.NamespaceUID != s.Status.SandboxNamespaceUID || b.GroupUID != s.Spec.GroupRef.UID || len(b.Items) == 0 {
		return nil, fmt.Errorf("sandbox baseline identity mismatch")
	}
	return b, nil
}

func Provision(ctx context.Context, pivot, member client.Client, s *app.AgentSession, g *app.ResourceGroup) error {
	if _, err := LoadBaseline(ctx, pivot, s); !apierrors.IsNotFound(err) {
		return err
	}
	if s.Status.Phase == app.SessionPhaseReady || meta.IsStatusConditionTrue(s.Status.Conditions, Initialized) {
		return fmt.Errorf("baseline missing; rebuild the session")
	}
	items, err := Plan(ctx, member, g, s, s.Status.SandboxNamespace)
	if err != nil {
		return err
	}
	b := Baseline{SessionUID: string(s.UID), NamespaceUID: s.Status.SandboxNamespaceUID, GroupUID: s.Spec.GroupRef.UID}
	for _, r := range items {
		if r.Blocked != "" {
			if s.Annotations[ReplicaSelection] != "*" || r.Source.Kind == "Deployment" || r.Source.Kind == "StatefulSet" {
				return fmt.Errorf("%s: %s", r.Source.Name, r.Blocked)
			}
			continue
		}
		b.Items = append(b.Items, r)
	}
	if len(b.Items) == 0 {
		return fmt.Errorf("no safely replicable resource")
	}
	for i := range b.Items {
		r := &b.Items[i]
		obj := r.Initial
		obj.SetAnnotations(map[string]string{ReplicaOwner: b.SessionUID, "kubecube.io/source-uid": r.Source.UID, "kubecube.io/source-version": r.Version})
		desired := obj.GetAnnotations()
		if err := member.Create(ctx, obj); err != nil {
			if !apierrors.IsAlreadyExists(err) {
				return err
			}
			existing := &u.Unstructured{}
			existing.SetGroupVersionKind(obj.GroupVersionKind())
			if err := member.Get(ctx, client.ObjectKeyFromObject(obj), existing); err != nil {
				return err
			}
			for k, v := range desired {
				if existing.GetAnnotations()[k] != v {
					return fmt.Errorf("replica conflict for %s", obj.GetName())
				}
			}
			r.Initial = existing
		}
	}
	data, err := json.Marshal(b)
	if err != nil {
		return err
	}
	key := BaselineKey(s)
	immutable := true
	return pivot.Create(ctx, &core.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: key.Namespace, Name: key.Name}, Immutable: &immutable, Data: map[string][]byte{"baseline": data}})
}

func ProofKey(s *app.AgentSession) client.ObjectKey {
	return client.ObjectKey{Namespace: env.CubeNamespace(), Name: "sandbox-proof-" + string(s.UID)}
}

// CheckBusiness applies to both experimental writes and promotion. Infrastructure
// objects, arbitrary credential mounts and external Services are never writable.
func CheckBusiness(obj *u.Unstructured, ns string) error {
	if !BusinessObject(obj) || obj.GetNamespace() != "" && obj.GetNamespace() != ns || len(obj.GetOwnerReferences()) > 0 || len(obj.GetFinalizers()) > 0 || obj.GetLabels()[resourcegroup.Label] != "" {
		return fmt.Errorf("only sandbox business resources may be changed")
	}
	for key := range obj.GetAnnotations() {
		if key != ReplicaOwner && key != "kubecube.io/source-version" && key != "kubecube.io/source-uid" && key != "deployment.kubernetes.io/revision" {
			return fmt.Errorf("custom annotations are unavailable in the sandbox")
		}
	}
	spec := fields(obj.Object, "spec")
	if obj.GetKind() == "Service" {
		if t := spec["type"]; t != nil && t != "ClusterIP" || len(entries(spec, "externalIPs")) > 0 || spec["externalName"] != nil || len(fields(spec, "selector")) == 0 {
			return fmt.Errorf("an internal Service with a selector is required")
		}
	}
	if obj.GetKind() == "ConfigMap" || obj.GetKind() == "Service" {
		return nil
	}
	pod := podSpec(obj)
	if pod == nil || pod["enableServiceLinks"] != false || len(entries(pod, "hostAliases")) != 0 || pod["dnsConfig"] != nil || pod["dnsPolicy"] != nil && pod["dnsPolicy"] != "ClusterFirst" {
		return fmt.Errorf("disable service links and use isolated cluster DNS")
	}
	if pod["automountServiceAccountToken"] != false || pod["serviceAccountName"] != nil && pod["serviceAccountName"] != "default" || pod["serviceAccount"] != nil && pod["serviceAccount"] != "default" || len(entries(pod, "imagePullSecrets")) > 0 || len(entries(spec, "volumeClaimTemplates")) > 0 || pod["nodeName"] != nil || pod["runtimeClassName"] != nil || len(fields(fields(fields(spec, "template"), "metadata"), "annotations")) > 0 {
		return fmt.Errorf("workloads must disable credentials and use an isolated pod template")
	}
	for _, v := range entries(pod, "volumes") {
		vol, _ := v.(map[string]interface{})
		if fields(vol, "emptyDir") == nil && fields(vol, "configMap") == nil {
			return fmt.Errorf("only emptyDir and local ConfigMap volumes are allowed")
		}
	}
	for _, k := range []string{"containers", "initContainers"} {
		for _, v := range entries(pod, k) {
			c, _ := v.(map[string]interface{})
			if fields(c, "securityContext")["allowPrivilegeEscalation"] != false {
				return fmt.Errorf("privilege escalation must be disabled")
			}
			for _, port := range entries(c, "ports") {
				m, _ := port.(map[string]interface{})
				if m["hostPort"] != nil {
					return fmt.Errorf("host ports are unavailable")
				}
			}
			for _, entry := range entries(c, "env") {
				e, _ := entry.(map[string]interface{})
				if fields(e, "valueFrom")["secretKeyRef"] != nil {
					return fmt.Errorf("secret reference forbidden")
				}
			}
			for _, entry := range entries(c, "envFrom") {
				e, _ := entry.(map[string]interface{})
				if e["secretRef"] != nil {
					return fmt.Errorf("secret reference forbidden")
				}
			}
		}
	}
	return nil
}

// ReplicaNetwork is closed to other namespaces except for cluster DNS.
func ReplicaNetwork() network.NetworkPolicySpec {
	self := network.NetworkPolicyPeer{PodSelector: &metav1.LabelSelector{}}
	dns := network.NetworkPolicyPeer{NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": "kube-system"}}, PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"k8s-app": "kube-dns"}}}
	udp, tcp := core.ProtocolUDP, core.ProtocolTCP
	port := intstr.FromInt(53)
	return network.NetworkPolicySpec{
		PolicyTypes: []network.PolicyType{network.PolicyTypeIngress, network.PolicyTypeEgress},
		Ingress:     []network.NetworkPolicyIngressRule{{From: []network.NetworkPolicyPeer{self}}},
		Egress:      []network.NetworkPolicyEgressRule{{To: []network.NetworkPolicyPeer{dns}, Ports: []network.NetworkPolicyPort{{Protocol: &udp, Port: &port}, {Protocol: &tcp, Port: &port}}}, {To: []network.NetworkPolicyPeer{self}}},
	}
}

// Kubernetes grants the union of matching policies. An additional policy
// invalidates the isolation guarantee even if our own policy still exists.
func CheckIsolation(ctx context.Context, member client.Reader, s *app.AgentSession) error {
	ns := &core.Namespace{}
	if !IsolationAvailable(s.Spec.GroupRef.Cluster) || s.Status.SandboxNamespace == "" {
		return fmt.Errorf("sandbox isolation unavailable")
	}
	if err := member.Get(ctx, client.ObjectKey{Name: s.Status.SandboxNamespace}, ns); err != nil {
		return err
	}
	if string(ns.UID) != s.Status.SandboxNamespaceUID || ns.DeletionTimestamp != nil || ns.Labels[resourcegroup.SandboxLabel] != string(s.UID) || ns.Labels["pod-security.kubernetes.io/enforce"] != "restricted" {
		return fmt.Errorf("sandbox identity or Pod Security changed")
	}
	policies := &network.NetworkPolicyList{}
	if err := member.List(ctx, policies, client.InNamespace(ns.Name)); err != nil {
		return err
	}
	if len(policies.Items) != 1 || policies.Items[0].Name != "sandbox-deny" || policies.Items[0].DeletionTimestamp != nil || !canonicalEqual(policies.Items[0].Spec, ReplicaNetwork()) {
		return fmt.Errorf("sandbox requires exclusive network isolation")
	}
	return nil
}
