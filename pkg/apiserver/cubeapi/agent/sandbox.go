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

package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/agentapi"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/clog"
	"github.com/kubecube-io/kubecube/pkg/permission"
	"github.com/kubecube-io/kubecube/pkg/resourcegroup"
	"github.com/kubecube-io/kubecube/pkg/sandbox"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/kubecube-io/kubecube/pkg/utils/errcode"
)

const (
	// changeSetPhaseApplying is written before anything reaches the cluster, so a
	// set whose apply never finished is still there to be inspected (N8).
	changeSetPhaseApplying = "Applying"

	// changeSetPhaseApplied and changeSetPhaseFailed are the two outcomes.
	changeSetPhaseApplied = "Applied"
	changeSetPhaseFailed  = "Failed"

	// changeSetDataKey is where the manifests live in the change set ConfigMap.
	// It is the key pkg/sandbox reads, so a set recorded here is readable by the
	// package's own Load.
	changeSetDataKey = "manifests"

	// evidenceDataKey is where a change set keeps what validate proved about it.
	evidenceDataKey = "evidence"

	// smokeDeadlineSeconds bounds a smoke test Job, so a workload that hangs does
	// not hold the session's record open forever.
	smokeDeadlineSeconds int64 = 120

	// smokeJobLabel marks the Jobs a session's smoke tests created.
	smokeJobLabel = "kubecube.io/sandbox-smoke-test"

	// maxSmokeRecords bounds the records one session keeps, newest last, so the
	// status cannot grow without limit.
	maxSmokeRecords = 8
)

// sandboxWriter is the part of pkg/sandbox the executor uses. It is an
// interface so a test can make an apply fail without a cluster whose API server
// refuses one.
type sandboxWriter interface {
	DryRun(ctx context.Context, objs []unstructured.Unstructured) error
	Apply(ctx context.Context, objs []unstructured.Unstructured) error
}

// sandboxWriterFor builds the writer a sandbox mutation runs on. It is a
// variable for the same reason: the interface above is what a test replaces.
var sandboxWriterFor = func(cli client.Client, policy sandbox.Policy) sandboxWriter {
	return sandbox.Applier{Client: cli, Policy: policy}
}

// sandboxClientOf builds the client an agent's sandbox writes run on: the
// session's owner, with the agent's marker group attached.
var sandboxClientOf = func(cluster, owner, sessionUID string) (client.Client, error) {
	config, err := MemberConfig(cluster, owner, sessionUID)
	if err != nil {
		return nil, err
	}
	cli, err := client.New(config, client.Options{})
	if err != nil {
		return nil, fmt.Errorf("building the session's member client: %w", err)
	}
	return cli, nil
}

// sandboxPlatformClientOf builds the platform's own client for a member cluster.
// It is used for the reads the sandbox's owner is not given: the namespace's
// identity, the quota's status, and the namespace's deletion.
var sandboxPlatformClientOf = func(cluster string) (client.Client, error) {
	cli := clients.Interface().Kubernetes(cluster)
	if cli == nil {
		return nil, fmt.Errorf("the cluster %q has no client", cluster)
	}
	return cli.Direct(), nil
}

// AddSandboxApisTo registers the sandbox-write tools an agent session calls.
func AddSandboxApisTo(group *gin.RouterGroup) {
	group.POST(relative(agentapi.ValidateChange()), validateSandboxChange)
	group.POST(relative(agentapi.ChangeSets()), applySandboxChangeSet)
	group.POST(relative(agentapi.ChangeSets())+"/:changeset/rollback", rollbackSandboxChangeSet)
	group.POST(relative(agentapi.SmokeTests()), runSandboxSmokeTest)
	group.DELETE(relative(agentapi.Sandbox()), destroySandbox)
}

// sandboxTarget is one request's way into a session's sandbox: the session, the
// clients the writes and the platform's own reads run on, and the namespace's
// identity as it is right now.
type sandboxTarget struct {
	session   appv1.AgentSession
	client    client.Client
	platform  client.Client
	namespace string
	uid       string
	// kinds is the session group's authorization kind policy, applied to the
	// manifests a sandbox write installs as well as to resource tools.
	kinds permission.KindPolicy
}

// sandboxTargetOf establishes the sandbox one write tool runs in.
//
// The order is the rule: the session has to be Ready, sandbox.enabled has to be
// true, the tool has to be in its allowlist, and the namespace has to be the
// one the session recorded 闂?read live, because the object the session was
// created under is not the one that exists now (N3).
func sandboxTargetOf(c *gin.Context, tool appv1.ToolName) (*sandboxTarget, bool) {
	session, ok := requireAgentSession(c)
	if !ok {
		return nil, false
	}

	if session.Status.Phase != appv1.SessionPhaseReady {
		fail(c, http.StatusConflict, "the session is %s, and a sandbox write needs a %s session", session.Status.Phase, appv1.SessionPhaseReady)
		return nil, false
	}
	if !session.WantsSandbox() {
		fail(c, http.StatusForbidden, "the session is readonly, and %s writes to a sandbox", tool)
		return nil, false
	}
	if !sandboxToolListed(session, tool) {
		fail(c, http.StatusForbidden, "the session was not granted the tool %s", tool)
		return nil, false
	}

	cluster := sessionScopeCluster(&session)
	owner := session.Spec.Owner.User
	sessionUID := string(session.UID)
	if cluster == "" || owner == "" || sessionUID == "" {
		fail(c, http.StatusConflict, "the session is missing the cluster, owner or uid a sandbox write is attributed to")
		return nil, false
	}

	namespace := session.Status.SandboxNamespace
	if namespace == "" || session.Status.SandboxNamespaceUID == "" {
		fail(c, http.StatusConflict, "the session has no sandbox yet")
		return nil, false
	}

	if session.Annotations[sandbox.ReplicaSelection] != "" && !sandbox.IsolationAvailable(cluster) {
		fail(c, 403, "sandbox isolation unavailable")
		return nil, false
	}
	subject, err := sandboxClientOf(cluster, owner, sessionUID)
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return nil, false
	}
	platform, err := sandboxPlatformClientOf(cluster)
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return nil, false
	}

	live := &corev1.Namespace{}
	if err := platform.Get(c.Request.Context(), types.NamespacedName{Name: namespace}, live); err != nil {
		if apierrors.IsNotFound(err) {
			fail(c, http.StatusConflict, "the session's sandbox %q no longer exists, so the session has to be established again", namespace)
			return nil, false
		}
		fail(c, http.StatusInternalServerError, "reading the session's sandbox: %s", err.Error())
		return nil, false
	}
	if string(live.UID) != session.Status.SandboxNamespaceUID {
		fail(c, http.StatusConflict, "the sandbox %q was replaced (uid %s, the session records %s), so the token has to be issued again",
			namespace, live.UID, session.Status.SandboxNamespaceUID)
		return nil, false
	}
	if live.DeletionTimestamp != nil || live.Labels[resourcegroup.SandboxLabel] != sessionUID {
		fail(c, http.StatusConflict, "the namespace %q is not this session's sandbox", namespace)
		return nil, false
	}

	group, err := GroupOfSession(c.Request.Context(), &session)
	if err != nil {
		fail(c, http.StatusInternalServerError, "reading the session's group: %s", err.Error())
		return nil, false
	}

	return &sandboxTarget{
		session:   session,
		client:    subject,
		platform:  platform,
		namespace: namespace,
		uid:       session.Status.SandboxNamespaceUID,
		kinds:     permission.KindPolicyOf(group.Spec.Scope),
	}, true
}

// sandboxToolListed reports whether a session's allowlist names one tool.
func sandboxToolListed(session appv1.AgentSession, tool appv1.ToolName) bool {
	for _, granted := range session.Spec.Tools {
		if granted == tool {
			return true
		}
	}
	return false
}

// sandboxRequestBody is what the three manifest tools accept.
type sandboxRequestBody struct {
	Pod       string   `json:"pod,omitempty"`
	Container string   `json:"container,omitempty"`
	Remove    string   `json:"remove,omitempty"`
	UID       string   `json:"uid,omitempty"`
	Selection []string `json:"selection,omitempty"`
	// Manifests are YAML or JSON documents. A tool may send them instead of
	// naming a recorded change set.
	Manifests []string `json:"manifests,omitempty"`

	// ChangeSet names a recorded set to validate.
	ChangeSet string `json:"changeSet,omitempty"`
}

// validateSandboxChange gathers the evidence a change is proposed on: the policy
// check, the server-side dry run and the quota estimate, bound to the change set
// they describe (D14).
//
// It writes the evidence into the change set's ConfigMap rather than answering
// it alone, because the person who reviews a change reads the evidence from the
// same object the digest binds. When the caller sends manifests instead of a
// change set there is nothing to write to, and the answer says so.
func validateSandboxChange(c *gin.Context) {
	target, ok := sandboxTargetOf(c, appv1.ToolValidateChange)
	if !ok {
		return
	}

	var body sandboxRequestBody
	if err := decodeBody(c, &body); err != nil {
		fail(c, http.StatusBadRequest, "the request could not be read: %s", err.Error())
		return
	}
	if target.session.Annotations[sandbox.ReplicaSelection] != "" && len(body.Manifests) == 0 {
		if body.Pod != "" || body.UID != "" || body.Container != "" {
			readSandboxLogs(c, target, body)
			return
		}
		validateBusinessChanges(c, target, body.Selection)
		return
	}
	if body.ChangeSet == "" && len(body.Manifests) == 0 {
		fail(c, http.StatusBadRequest, "the request names neither a change set nor manifests to validate")
		return
	}

	answer := gin.H{"changeSet": body.ChangeSet, "sandboxUID": target.uid}

	// Resolving the content first: a recorded set carries its own digest, and the
	// evidence has to be able to name exactly what was checked.
	var (
		objects []unstructured.Unstructured
		digest  string
		record  *recordedChangeSet
	)
	switch {
	case body.ChangeSet != "":
		loaded, loadErr := loadChangeSet(c.Request.Context(), target.client, target.namespace, body.ChangeSet)
		if loadErr != nil {
			if apierrors.IsNotFound(loadErr) {
				fail(c, http.StatusNotFound, "the change set %q was not found in the session's sandbox", body.ChangeSet)
				return
			}
			fail(c, http.StatusInternalServerError, "reading the change set: %s", loadErr.Error())
			return
		}
		record, objects, digest = loaded, loaded.objects, loaded.digest
	default:
		parsed, parseErr := parseManifests(body.Manifests)
		if parseErr != nil {
			fail(c, http.StatusBadRequest, "the manifests could not be read: %s", parseErr.Error())
			return
		}
		computed, digestErr := changeSetDigest(parsed)
		if digestErr != nil {
			fail(c, http.StatusInternalServerError, "%s", digestErr.Error())
			return
		}
		objects, digest = parsed, computed
		answer["digest"] = digest
		// A caller that validated the manifests before applying them expects the
		// evidence to be found again when it proposes. If a set with this digest
		// was already recorded, the evidence is written onto it; otherwise there
		// is nothing to bind to and the answer says so.
		if existing, findErr := findChangeSetByDigest(c.Request.Context(), target.client, target.namespace, digest); findErr == nil && existing != nil {
			record = existing
			answer["changeSet"] = existing.name
		}
	}

	if target.session.Annotations[sandbox.ReplicaSelection] != "" && !policyAllows(c, target, objects) {
		return
	}
	writer := sandboxWriterFor(target.client, sandboxPolicy(target.namespace, target.kinds))

	policyResult := appv1.EvidencePassed
	if violations := sandboxPolicy(target.namespace, target.kinds).Check(objects); len(violations) > 0 {
		policyResult = appv1.EvidenceFailed
		answer["violations"] = violationStrings(violations)
	}

	dryRunResult := appv1.EvidencePassed
	if err := writer.DryRun(c.Request.Context(), objects); err != nil {
		dryRunResult = appv1.EvidenceFailed
		answer["dryRunError"] = err.Error()
	}

	delta, remaining, quotaOK := quotaEstimate(c.Request.Context(), target.platform, target.namespace, objects)
	evidence := changeSetEvidence{
		Digest:      digest,
		SandboxUID:  target.uid,
		SessionUID:  string(target.session.UID),
		DryRun:      dryRunResult,
		Policy:      policyResult,
		SmokeTest:   smokeResultOf(target.session),
		Quota:       appv1.EvidenceQuota{Delta: delta, Remaining: remaining},
		ValidatedAt: &metav1.Time{Time: time.Now().UTC()},
	}

	if target.session.Annotations[sandbox.ReplicaSelection] != "" {
		record = nil
		evidence.SmokeTest = appv1.EvidenceNotRun
	}
	if record != nil {
		if err := recordEvidence(c.Request.Context(), target.client, record, evidence); err != nil {
			fail(c, http.StatusInternalServerError, "recording the evidence: %s", err.Error())
			return
		}
	}

	answer["evidence"] = evidence
	answer["answer"] = agentapi.ValidateAnswer{
		DryRun:         dryRunResult,
		Policy:         policyResult,
		SmokeTest:      evidence.SmokeTest,
		QuotaEstimated: quotaOK,
		Notes:          validationNotes(dryRunResult, policyResult, quotaOK, record != nil),
	}
	succeed(c, answer)
}

// applySandboxChangeSet applies a manifest set into the sandbox.
//
// The change set is recorded first, with phase Applying, and only then does
// anything reach the cluster. That order is the point: an apply that fails
// halfway leaves a record of what was attempted and of what it reached, which is
// what makes the failure inspectable instead of invisible (N8). The lock makes
// the writes of one session serial (N17).
func applySandboxChangeSet(c *gin.Context) {
	target, ok := sandboxTargetOf(c, appv1.ToolSandboxApply)
	if !ok {
		return
	}

	var body sandboxRequestBody
	if err := decodeBody(c, &body); err != nil {
		fail(c, http.StatusBadRequest, "the request could not be read: %s", err.Error())
		return
	}
	if body.Remove != "" || body.UID != "" {
		if body.UID == "" || body.Remove == "" || len(body.Manifests) != 0 || target.session.Annotations[sandbox.ReplicaSelection] == "" {
			fail(c, 400, "remove requires Kind/name and uid only")
			return
		}
		removeSandboxResource(c, target, body)
		return
	}
	if len(body.Manifests) == 0 {
		fail(c, http.StatusBadRequest, "the request carries no manifests to apply")
		return
	}

	objects, err := parseManifests(body.Manifests)
	if err != nil {
		fail(c, http.StatusBadRequest, "the manifests could not be read: %s", err.Error())
		return
	}
	if !policyAllows(c, target, objects) {
		return
	}

	lock, ok := lockSandbox(c, target)
	if !ok {
		return
	}
	defer releaseSandboxLock(c, lock)

	result, ok := applyRecorded(c, target, objects)
	if !ok {
		return
	}
	succeed(c, result)
}

// rollbackSandboxChangeSet returns the sandbox to a recorded change set.
func rollbackSandboxChangeSet(c *gin.Context) {
	target, ok := sandboxTargetOf(c, appv1.ToolSandboxRollback)
	if !ok {
		return
	}

	name := c.Param("changeset")
	if name == "" {
		fail(c, http.StatusBadRequest, "the request names no change set to return to")
		return
	}

	record, err := loadChangeSet(c.Request.Context(), target.client, target.namespace, name)
	if err != nil {
		if apierrors.IsNotFound(err) {
			fail(c, http.StatusNotFound, "the change set %q was not found in the session's sandbox", name)
			return
		}
		fail(c, http.StatusInternalServerError, "reading the change set: %s", err.Error())
		return
	}
	if !policyAllows(c, target, record.objects) {
		return
	}

	lock, ok := lockSandbox(c, target)
	if !ok {
		return
	}
	defer releaseSandboxLock(c, lock)

	result, ok := applyRecorded(c, target, record.objects)
	if !ok {
		return
	}
	result["rolledBackTo"] = name
	succeed(c, result)
}

// applyRecorded records a change set and then applies its manifests one at a
// time, so the record can say per object what happened. A failure stops the run
// and leaves the set in phase Failed.
func applyRecorded(c *gin.Context, target *sandboxTarget, objects []unstructured.Unstructured) (gin.H, bool) {
	record, err := recordChangeSet(c.Request.Context(), target.client, target.namespace, string(target.session.UID), target.uid, objects, changeSetPhaseApplying)
	if err != nil {
		fail(c, http.StatusInternalServerError, "recording the change set: %s", err.Error())
		return nil, false
	}

	writer := sandboxWriterFor(target.client, sandboxPolicy(target.namespace, target.kinds))
	results := make([]objectResult, 0, len(objects))
	phase := changeSetPhaseApplied
	var firstErr error

	for _, object := range sandbox.Order(objects) {
		result := objectResult{
			APIVersion: object.GetAPIVersion(),
			Kind:       object.GetKind(),
			Namespace:  object.GetNamespace(),
			Name:       object.GetName(),
		}
		if firstErr != nil {
			result.Status = "Skipped"
			result.Message = "an earlier object failed"
			results = append(results, result)
			continue
		}
		if applyErr := writer.Apply(c.Request.Context(), []unstructured.Unstructured{object}); applyErr != nil {
			phase = changeSetPhaseFailed
			firstErr = applyErr
			result.Status = "Failed"
			result.Message = applyErr.Error()
			results = append(results, result)
			continue
		}
		result.Status = "Applied"
		results = append(results, result)
	}

	if err := finishChangeSet(c.Request.Context(), target.client, record, phase, results); err != nil {
		clog.Warn("agent sandbox: cannot record the change set's outcome: %v", err)
	}

	answer := gin.H{
		"name":    record.name,
		"digest":  record.digest,
		"phase":   phase,
		"results": results,
	}
	if firstErr != nil {
		answer["error"] = firstErr.Error()
		c.JSON(http.StatusInternalServerError, answer)
		c.Abort()
		return nil, false
	}
	return answer, true
}

// policyAllows answers a request with 403 when a manifest set breaks the sandbox
// policy, and reports false. A set that targets another namespace, names a
// cluster-scoped kind or runs a privileged container is refused before anything
// is recorded: a refusal that changes nothing is cheaper to reason about than a
// change set that exists because something was refused.
func policyAllows(c *gin.Context, target *sandboxTarget, objects []unstructured.Unstructured) bool {
	for i := range objects {
		if err := sandbox.CheckBusiness(&objects[i], target.namespace); err != nil {
			fail(c, http.StatusForbidden, "%s", err.Error())
			return false
		}
	}
	violations := sandboxPolicy(target.namespace, target.kinds).Check(objects)
	if len(violations) == 0 {
		return true
	}
	info := &errcode.ErrorInfoData{
		ErrorInfo: errcode.CustomReturn(http.StatusForbidden, "the manifest set was refused: %s", strings.Join(violationStrings(violations), "; ")),
	}
	info.Data = map[string]interface{}{"violations": violationStrings(violations)}
	c.JSON(http.StatusForbidden, info)
	c.Abort()
	return false
}

// lockSandbox claims the sandbox for one mutation and answers 409 when another
// request holds it.
func lockSandbox(c *gin.Context, target *sandboxTarget) (*sandboxLock, bool) {
	lock, err := acquireSandboxLock(c.Request.Context(), target.client, target.namespace, string(target.session.UID))
	if err == nil {
		if target.session.Annotations[sandbox.ReplicaSelection] != "" {
			if err := checkSandboxWriter(c, target); err != nil {
				releaseSandboxLock(c, lock)
				fail(c, 409, "%s", err.Error())
				return nil, false
			}
		}
		return lock, true
	}
	if err != errSandboxLocked {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return nil, false
	}

	info := &errcode.ErrorInfoData{
		ErrorInfo: errcode.CustomReturn(http.StatusConflict, "the session's sandbox is being changed by another request"),
	}
	info.Data = map[string]interface{}{"retryAfterSeconds": lockRetryAfterSeconds}
	c.JSON(http.StatusConflict, info)
	c.Abort()
	return nil, false
}

// releaseSandboxLock gives the sandbox back. A failure here is not the caller's
// problem: the write already happened, and the controller clears a lock that was
// left behind.
func releaseSandboxLock(c *gin.Context, lock *sandboxLock) {
	if err := lock.release(c.Request.Context()); err != nil {
		clog.Warn("agent sandbox: %v", err)
	}
}

// objectResult is one object's outcome in a change set.
type objectResult struct {
	APIVersion string `json:"apiVersion,omitempty"`
	Kind       string `json:"kind,omitempty"`
	Namespace  string `json:"namespace,omitempty"`
	Name       string `json:"name,omitempty"`
	Status     string `json:"status"`
	Message    string `json:"message,omitempty"`
}

// recordedChangeSet is a change set as the sandbox holds it.
type recordedChangeSet struct {
	name      string
	namespace string
	digest    string
	objects   []unstructured.Unstructured
	data      map[string]string
}

// changeSetEvidence is what validate proved about one change set. It is stored
// on the set itself so a proposal can copy it and a reviewer can read the same
// snapshot the digest names.
type changeSetEvidence struct {
	Digest      string               `json:"digest"`
	SandboxUID  string               `json:"sandboxUID"`
	SessionUID  string               `json:"sessionUID"`
	DryRun      appv1.EvidenceResult `json:"dryRun"`
	Policy      appv1.EvidenceResult `json:"policy"`
	SmokeTest   appv1.EvidenceResult `json:"smokeTest"`
	Quota       appv1.EvidenceQuota  `json:"quota"`
	ValidatedAt *metav1.Time         `json:"validatedAt,omitempty"`
}

// recordChangeSet writes a new change set in phase Applying.
//
// It numbers the set after the ones the sandbox already holds, which is what
// makes the history readable; the name is not an idempotency key, because two
// applies of the same manifests are two changes.
func recordChangeSet(ctx context.Context, cli client.Client, namespace, sessionUID, sandboxUID string, objects []unstructured.Unstructured, phase string) (*recordedChangeSet, error) {
	encoded, digest, err := encodeChangeSet(objects)
	if err != nil {
		return nil, err
	}

	name, err := nextChangeSetName(ctx, cli, namespace)
	if err != nil {
		return nil, err
	}

	configMap := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: namespace,
			Labels: map[string]string{
				sandbox.ChangeSetLabel:    constants.TrueStr,
				constants.LabelSessionUID: sessionUID,
				"kubecube.io/sandbox-uid": sandboxUID,
			},
		},
		Data: map[string]string{
			changeSetDataKey: encoded,
			"digest":         digest,
			"phase":          phase,
			"sandboxUID":     sandboxUID,
			"sessionUID":     sessionUID,
		},
	}
	if err := cli.Create(ctx, configMap); err != nil {
		return nil, err
	}
	return &recordedChangeSet{name: name, namespace: namespace, digest: digest, objects: objects, data: configMap.Data}, nil
}

// finishChangeSet writes the outcome and the per-object results onto a set.
func finishChangeSet(ctx context.Context, cli client.Client, record *recordedChangeSet, phase string, results []objectResult) error {
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		current := &corev1.ConfigMap{}
		key := client.ObjectKey{Namespace: record.namespace, Name: record.name}
		if err := cli.Get(ctx, key, current); err != nil {
			return err
		}
		if current.Data == nil {
			current.Data = map[string]string{}
		}
		encoded, err := json.Marshal(results)
		if err != nil {
			return err
		}
		current.Data["phase"] = phase
		current.Data["results"] = string(encoded)
		return cli.Update(ctx, current)
	})
}

// loadChangeSet reads a recorded set back.
func loadChangeSet(ctx context.Context, cli client.Client, namespace, name string) (*recordedChangeSet, error) {
	configMap := &corev1.ConfigMap{}
	if err := cli.Get(ctx, types.NamespacedName{Namespace: namespace, Name: name}, configMap); err != nil {
		return nil, err
	}
	objects, err := decodeChangeSet(configMap.Data[changeSetDataKey])
	if err != nil {
		return nil, err
	}
	return &recordedChangeSet{
		name:      name,
		namespace: namespace,
		digest:    configMap.Data["digest"],
		objects:   objects,
		data:      configMap.Data,
	}, nil
}

// recordEvidence writes the evidence onto a change set.
func recordEvidence(ctx context.Context, cli client.Client, record *recordedChangeSet, evidence changeSetEvidence) error {
	encoded, err := json.Marshal(evidence)
	if err != nil {
		return err
	}
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		current := &corev1.ConfigMap{}
		key := client.ObjectKey{Namespace: record.namespace, Name: record.name}
		if err := cli.Get(ctx, key, current); err != nil {
			return err
		}
		if current.Data == nil {
			current.Data = map[string]string{}
		}
		current.Data[evidenceDataKey] = string(encoded)
		return cli.Update(ctx, current)
	})
}

// findChangeSetByDigest answers the newest recorded change set whose content
// digest equals the given one, or nil when the sandbox holds none.
//
// It is what lets a caller validate manifests before applying them: once the set
// is applied the evidence has an object to live on, and the proposal that
// follows finds it by the digest both sides compute from the content.
func findChangeSetByDigest(ctx context.Context, cli client.Client, namespace, digest string) (*recordedChangeSet, error) {
	if digest == "" {
		return nil, nil
	}
	sets := &corev1.ConfigMapList{}
	if err := cli.List(ctx, sets, client.InNamespace(namespace), client.MatchingLabels{sandbox.ChangeSetLabel: constants.TrueStr}); err != nil {
		return nil, err
	}

	var newest *recordedChangeSet
	highest := 0
	for i := range sets.Items {
		configMap := &sets.Items[i]
		if configMap.Data["digest"] != digest {
			continue
		}
		number, ok := changeSetNumber(configMap.Name)
		if !ok || number < highest {
			continue
		}
		objects, err := decodeChangeSet(configMap.Data[changeSetDataKey])
		if err != nil {
			continue
		}
		highest = number
		newest = &recordedChangeSet{
			name:      configMap.Name,
			namespace: namespace,
			digest:    digest,
			objects:   objects,
			data:      configMap.Data,
		}
	}
	return newest, nil
}

// nextChangeSetName numbers a new set after the ones the sandbox holds.
func nextChangeSetName(ctx context.Context, cli client.Client, namespace string) (string, error) {
	sets := &corev1.ConfigMapList{}
	if err := cli.List(ctx, sets, client.InNamespace(namespace), client.MatchingLabels{sandbox.ChangeSetLabel: constants.TrueStr}); err != nil {
		return "", err
	}

	highest := 0
	for i := range sets.Items {
		number, ok := changeSetNumber(sets.Items[i].Name)
		if ok && number > highest {
			highest = number
		}
	}
	return fmt.Sprintf("change-%04d", highest+1), nil
}

func changeSetNumber(name string) (int, bool) {
	if !strings.HasPrefix(name, "change-") {
		return 0, false
	}
	number, err := strconv.Atoi(strings.TrimPrefix(name, "change-"))
	if err != nil {
		return 0, false
	}
	return number, true
}

// encodeChangeSet turns a set into the bytes stored for it and the digest that
// names them. The encoding is JSON because it round-trips an object exactly: a
// manifest that went through a YAML encoder and came back is a different document
// in the places that matter, and the digest identifies what was validated.
func encodeChangeSet(objects []unstructured.Unstructured) (string, string, error) {
	documents := make([]map[string]interface{}, 0, len(objects))
	for i := range objects {
		documents = append(documents, objects[i].Object)
	}
	encoded, err := json.Marshal(documents)
	if err != nil {
		return "", "", fmt.Errorf("encoding the change set: %w", err)
	}
	sum := sha256.Sum256(encoded)
	return string(encoded), "sha256:" + hex.EncodeToString(sum[:]), nil
}

// changeSetDigest computes the digest of a manifest set without storing it.
func changeSetDigest(objects []unstructured.Unstructured) (string, error) {
	_, digest, err := encodeChangeSet(objects)
	return digest, err
}

// decodeChangeSet reads a change set's manifests back.
func decodeChangeSet(encoded string) ([]unstructured.Unstructured, error) {
	if encoded == "" {
		return nil, fmt.Errorf("the change set holds no manifests")
	}
	var documents []map[string]interface{}
	if err := json.Unmarshal([]byte(encoded), &documents); err != nil {
		return nil, fmt.Errorf("decoding the change set: %w", err)
	}
	objects := make([]unstructured.Unstructured, 0, len(documents))
	for _, document := range documents {
		objects = append(objects, unstructured.Unstructured{Object: document})
	}
	return objects, nil
}

// parseManifests decodes the documents one request carries. A document may hold
// several YAML documents, which is what a person pastes.
func parseManifests(manifests []string) ([]unstructured.Unstructured, error) {
	objects := make([]unstructured.Unstructured, 0, len(manifests))
	for _, manifest := range manifests {
		if strings.TrimSpace(manifest) == "" {
			continue
		}
		decoder := utilyaml.NewYAMLOrJSONDecoder(strings.NewReader(manifest), 4096)
		for {
			document := map[string]interface{}{}
			err := decoder.Decode(&document)
			if err == io.EOF {
				break
			}
			if err != nil {
				return nil, err
			}
			if len(document) == 0 {
				continue
			}
			object := unstructured.Unstructured{Object: document}
			if object.GetKind() == "" || object.GetAPIVersion() == "" {
				return nil, fmt.Errorf("a document names no kind or apiVersion: %v", document)
			}
			objects = append(objects, object)
		}
	}
	if len(objects) == 0 {
		return nil, fmt.Errorf("the request carries no manifest")
	}
	return objects, nil
}

// sandboxPolicy is what a set applied into a sandbox has to satisfy. The
// registries come from the deployment's environment; an empty allowlist is the
// closed answer, and the check below enforces it (a library policy with no
// allowlist would allow every image).
func sandboxPolicy(namespace string, kinds permission.KindPolicy) sandbox.Policy {
	return sandbox.Policy{
		Namespace:         namespace,
		AllowedRegistries: allowedRegistries(),
		AllowedKinds:      kinds.Allowed,
		DeniedKinds:       kinds.Denied,
	}
}

// allowedRegistries reads the registry allowlist the deployment was configured
// with.
func allowedRegistries() []string { return sandbox.Registries() }

// violationStrings renders policy violations for a response.
func violationStrings(violations []sandbox.Violation) []string {
	out := make([]string, 0, len(violations))
	for _, violation := range violations {
		out = append(out, violation.String())
	}
	return out
}

// validationNotes say what a validation did not cover, because a reviewer reads
// these and an unqualified "passed" would claim more than was checked.
func validationNotes(dryRun, policy appv1.EvidenceResult, quotaOK, persisted bool) []string {
	notes := make([]string, 0, 4)
	if dryRun == appv1.EvidencePassed {
		notes = append(notes, "the API server accepted every document in a dry run")
	} else {
		notes = append(notes, "the API server refused at least one document")
	}
	if policy != appv1.EvidencePassed {
		notes = append(notes, "the sandbox policy refused at least one object; see violations")
	}
	if !quotaOK {
		notes = append(notes, "the quota estimate could not be read from the sandbox")
	}
	if !persisted {
		notes = append(notes, "no change set was named, so the evidence was answered but not stored; apply the manifests first to bind it")
	}
	return notes
}

// smokeResultOf reports what the session's latest smoke test proved. A smoke
// test runs in the sandbox rather than against one change set, so the most
// recent record is the evidence a change set can carry.
func smokeResultOf(session appv1.AgentSession) appv1.EvidenceResult {
	phase := ""
	for i := len(session.Status.SmokeTests) - 1; i >= 0; i-- {
		if session.Status.SmokeTests[i].Phase != "" {
			phase = session.Status.SmokeTests[i].Phase
			break
		}
	}
	switch phase {
	case "Succeeded":
		return appv1.EvidencePassed
	case "Failed", "Cancelled":
		return appv1.EvidenceFailed
	default:
		return appv1.EvidenceNotRun
	}
}

// quotaEstimate works out what a set asks for and what the sandbox has left.
func quotaEstimate(ctx context.Context, platform client.Client, namespace string, objects []unstructured.Unstructured) (corev1.ResourceList, corev1.ResourceList, bool) {
	delta := corev1.ResourceList{}
	for i := range objects {
		addPodResources(&objects[i], delta)
	}

	remaining := corev1.ResourceList{}
	quota := &corev1.ResourceQuota{}
	if err := platform.Get(ctx, types.NamespacedName{Namespace: namespace, Name: "sandbox-quota"}, quota); err != nil {
		return delta, remaining, false
	}
	for name, hard := range quota.Spec.Hard {
		left := hard.DeepCopy()
		if used, ok := quota.Status.Used[name]; ok {
			left.Sub(used)
		}
		remaining[name] = left
	}
	return delta, remaining, true
}

// addPodResources sums the container resources a workload asks for.
func addPodResources(object *unstructured.Unstructured, into corev1.ResourceList) {
	spec := podTemplateOf(object)
	if spec == nil {
		return
	}
	for _, field := range []string{"containers", "initContainers"} {
		containers, _, _ := unstructured.NestedSlice(spec, field)
		for _, entry := range containers {
			container, ok := entry.(map[string]interface{})
			if !ok {
				continue
			}
			for _, block := range []string{"resources"} {
				resources, _, _ := unstructured.NestedMap(container, block)
				for _, kind := range []string{"requests", "limits"} {
					values, _, _ := unstructured.NestedMap(resources, kind)
					for name, value := range values {
						text, ok := value.(string)
						if !ok {
							continue
						}
						quantity, err := resource.ParseQuantity(text)
						if err != nil {
							continue
						}
						key := corev1.ResourceName(name)
						existing := into[key]
						existing.Add(quantity)
						into[key] = existing
					}
				}
			}
		}
	}
}

// podTemplateOf returns the pod spec a workload carries, or nil.
func podTemplateOf(object *unstructured.Unstructured) map[string]interface{} {
	switch object.GetKind() {
	case "Pod":
		spec, _, _ := unstructured.NestedMap(object.Object, "spec")
		return spec
	case "CronJob":
		spec, _, _ := unstructured.NestedMap(object.Object, "spec", "jobTemplate", "spec", "template", "spec")
		return spec
	default:
		spec, _, _ := unstructured.NestedMap(object.Object, "spec", "template", "spec")
		return spec
	}
}

// runSandboxSmokeTest creates one smoke test Job and answers with its receipt.
//
// The Job's name is derived from the session and the caller's key (D13), so the
// API server's uniqueness is what makes a retry land on the first attempt's Job
// instead of creating a second one. The result arrives later: it is written into
// the session's status and the receipt names the record to poll.
func runSandboxSmokeTest(c *gin.Context) {
	target, ok := sandboxTargetOf(c, appv1.ToolRunSmokeTest)
	if !ok {
		return
	}

	var body struct {
		Selection      []string `json:"selection,omitempty"`
		Image          string   `json:"image,omitempty"`
		Command        []string `json:"command"`
		Container      string   `json:"container,omitempty"`
		IdempotencyKey string   `json:"idempotencyKey"`
	}
	if err := decodeBody(c, &body); err != nil {
		fail(c, http.StatusBadRequest, "the request could not be read: %s", err.Error())
		return
	}
	if body.IdempotencyKey == "" {
		fail(c, http.StatusBadRequest, "a smoke test needs an idempotency key")
		return
	}
	if len(body.Command) == 0 {
		fail(c, http.StatusBadRequest, "a smoke test needs a command to run")
		return
	}
	if body.Image == "" {
		body.Image = os.Getenv("MCP_SMOKE_IMAGE")
	}
	if body.Image == "" {
		fail(c, http.StatusBadRequest, "a smoke test needs an image, and none was given or configured")
		return
	}
	if err := checkSmokeImage(body.Image); err != nil {
		fail(c, http.StatusForbidden, "%s", err.Error())
		return
	}

	requestName, err := agentapi.RequestName(constants.RequestIDPrefixSmoke, string(target.session.UID), body.IdempotencyKey)
	if err != nil {
		fail(c, http.StatusBadRequest, "%s", err.Error())
		return
	}
	jobName := "smoke-" + strings.TrimPrefix(requestName, constants.RequestIDPrefixSmoke+"-")
	commandDigest, err := agentapi.ArgsDigest(append([]string{body.Image}, body.Command...))
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return
	}

	var proof *validationRecord
	if target.session.Annotations[sandbox.ReplicaSelection] != "" {
		lock, ok := lockSandbox(c, target)
		if !ok {
			return
		}
		defer releaseSandboxLock(c, lock)
		w, err := workspace(c.Request.Context(), target)
		if err != nil {
			fail(c, 409, "%s", err.Error())
			return
		}
		if len(body.Selection) > 0 {
			_, digest, err := w.Select(body.Selection)
			if err != nil {
				fail(c, 409, "%s", err.Error())
				return
			}
			proof = &validationRecord{Keys: body.Selection, Digest: digest, CommandDigest: commandDigest, Job: jobName, Image: body.Image}
		}
		existing := &batchv1.Job{}
		if err := target.platform.Get(c.Request.Context(), clientKey(target.namespace, jobName), existing); err == nil {
			digest := ""
			if proof != nil {
				digest = proof.Digest
			}
			if existing.Annotations["kubecube.io/command-digest"] != commandDigest || existing.Annotations["kubecube.io/validated-digest"] != digest || existing.Labels[constants.LabelSessionUID] != string(target.session.UID) {
				fail(c, 409, "smoke test key already used with different arguments")
				return
			}
			// A replay never restores an expired proof or clears a newer one.
			answer := receiptBody(smokeReceipt(target.session, requestName, "Pending"))
			answer["jobName"] = jobName
			succeedAccepted(c, answer)
			return
		} else if !apierrors.IsNotFound(err) {
			fail(c, 409, "checking smoke test key: %s", err)
			return
		}
		if err := saveProof(c.Request.Context(), target, &validationRecord{}); err != nil {
			fail(c, 500, "%s", err.Error())
			return
		}
	}
	off, on := false, true
	job := &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{
			Name:      jobName,
			Namespace: target.namespace,
			Labels: map[string]string{
				smokeJobLabel:             constants.TrueStr,
				constants.LabelSessionUID: string(target.session.UID),
			},
			Annotations: map[string]string{
				"kubecube.io/command-digest": commandDigest,
				"kubecube.io/smoke-image":    body.Image,
			},
		},
		Spec: batchv1.JobSpec{
			BackoffLimit:          int32Ptr(0),
			ActiveDeadlineSeconds: int64Ptr(smokeDeadlineSeconds),
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{
					smokeJobLabel:             constants.TrueStr,
					constants.LabelSessionUID: string(target.session.UID),
				}},
				Spec: corev1.PodSpec{
					AutomountServiceAccountToken: &off, EnableServiceLinks: &off,
					// The default BusyBox image has no non-root USER. Give the
					// smoke process a numeric identity under restricted Pod Security.
					SecurityContext: &corev1.PodSecurityContext{RunAsNonRoot: &on, RunAsUser: int64Ptr(65532), RunAsGroup: int64Ptr(65532), SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault}},
					RestartPolicy:   corev1.RestartPolicyNever,
					Containers: []corev1.Container{{
						SecurityContext: &corev1.SecurityContext{AllowPrivilegeEscalation: &off, Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}}},
						Name:            "smoke",
						Image:           body.Image,
						Command:         body.Command,
					}},
				},
			},
		},
	}

	if proof != nil {
		job.Annotations["kubecube.io/validated-digest"] = proof.Digest
	}
	if err := target.client.Create(c.Request.Context(), job); err != nil {
		if !apierrors.IsAlreadyExists(err) {
			fail(c, http.StatusInternalServerError, "creating the smoke test job: %s", err.Error())
			return
		}
		existing := &batchv1.Job{}
		if err := target.client.Get(c.Request.Context(), types.NamespacedName{Namespace: target.namespace, Name: jobName}, existing); err != nil {
			fail(c, http.StatusInternalServerError, "reading the existing smoke test job: %s", err.Error())
			return
		}
		if proof != nil {
			fail(c, 409, "start a fresh smoke test with a new key")
			return
		}
		if !agentapi.SameSubmission(existing.Annotations["kubecube.io/command-digest"], commandDigest) {
			fail(c, http.StatusConflict, "the idempotency key %q was already used for a smoke test with different arguments", body.IdempotencyKey)
			return
		}
	} else {
		record := appv1.SmokeTestRecord{
			Name:          requestName,
			Image:         body.Image,
			CommandDigest: commandDigest,
			JobName:       jobName,
			Phase:         "Pending",
		}
		if err := recordSmokeTest(c.Request.Context(), target.session, record); err != nil {
			fail(c, http.StatusInternalServerError, "recording the smoke test: %s", err.Error())
			return
		}
	}

	if proof != nil {
		proof.UID = string(job.UID)
		if err := saveProof(c.Request.Context(), target, proof); err != nil {
			fail(c, 500, "%s", err.Error())
			return
		}
	}
	answer := receiptBody(smokeReceipt(target.session, requestName, "Pending"))
	answer["jobName"] = jobName
	succeedAccepted(c, answer)
}

// recordSmokeTest appends one record to the session's status, newest last and
// bounded.
func recordSmokeTest(ctx context.Context, session appv1.AgentSession, record appv1.SmokeTestRecord) error {
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		current := &appv1.AgentSession{}
		key := types.NamespacedName{Namespace: session.Namespace, Name: session.Name}
		if err := clients.Interface().Kubernetes(constants.LocalCluster).Direct().Get(ctx, key, current); err != nil {
			return err
		}
		for i := range current.Status.SmokeTests {
			if current.Status.SmokeTests[i].Name == record.Name {
				current.Status.SmokeTests[i] = record
				return clients.Interface().Kubernetes(constants.LocalCluster).Direct().Status().Update(ctx, current)
			}
		}
		current.Status.SmokeTests = append(current.Status.SmokeTests, record)
		if len(current.Status.SmokeTests) > maxSmokeRecords {
			current.Status.SmokeTests = current.Status.SmokeTests[len(current.Status.SmokeTests)-maxSmokeRecords:]
		}
		return clients.Interface().Kubernetes(constants.LocalCluster).Direct().Status().Update(ctx, current)
	})
}

// receiptBody answers with a receipt's fields at the top level.
//
// The contract says an asynchronous tool answers with a receipt; flattening it
// rather than nesting it under one key is what lets a caller read requestId,
// phase and nextAction without knowing which tool produced them, and it is the
// shape the acceptance scripts poll with.
func receiptBody(receipt agentapi.Receipt) gin.H {
	encoded, err := json.Marshal(receipt)
	if err != nil {
		return gin.H{"requestId": receipt.RequestID, "phase": receipt.Phase}
	}
	body := gin.H{}
	_ = json.Unmarshal(encoded, &body)
	return body
}

// smokeReceipt is the receipt one smoke test answers with.
func smokeReceipt(session appv1.AgentSession, requestName, phase string) agentapi.Receipt {
	retryAfter := lockRetryAfterSeconds
	return agentapi.Receipt{
		RequestID:         requestName,
		Kind:              agentapi.RequestKindSmoke,
		Phase:             phase,
		WaitingOn:         agentapi.WaitingOnFor(agentapi.RequestKindSmoke, phase),
		NextAction:        agentapi.NextActionFor(agentapi.RequestKindSmoke, phase),
		RetryAfterSeconds: &retryAfter,
		Message:           fmt.Sprintf("the smoke test job %q runs in the session's sandbox", requestName),
	}
}

// checkSmokeImage refuses an image the deployment does not allow. An empty
// allowlist denies every image: the default is the closed answer, and a
// deployment that runs smoke tests states what it trusts.
func checkSmokeImage(image string) error {
	registries := allowedRegistries()
	if len(registries) == 0 {
		return fmt.Errorf("no container registry is allowed, so the smoke test image %q cannot be run", image)
	}
	for _, registry := range registries {
		if strings.HasPrefix(image, registry+"/") {
			return nil
		}
	}
	return fmt.Errorf("the smoke test image %q comes from a registry the deployment does not allow", image)
}

// destroySandbox deletes the session's sandbox and ends the session.
func destroySandbox(c *gin.Context) {
	target, ok := sandboxTargetOf(c, appv1.ToolDestroySandbox)
	if !ok {
		return
	}

	lock, ok := lockSandbox(c, target)
	if !ok {
		return
	}
	defer releaseSandboxLock(c, lock)

	// The controller retries namespace cleanup after the token has been retired.
	status := target.session.Status
	status.Phase = appv1.SessionPhaseExpired
	status.TokenJTI = ""
	meta.SetStatusCondition(&status.Conditions, metav1.Condition{
		Type:               "Expired",
		Status:             metav1.ConditionTrue,
		Reason:             "SandboxDestroyed",
		Message:            "the session's sandbox was destroyed by the session itself",
		ObservedGeneration: target.session.Generation,
	})
	if err := writeSessionStatus(c.Request.Context(), target.session, status); err != nil {
		fail(c, http.StatusInternalServerError, "ending the session: %s", err.Error())
		return
	}

	uid := types.UID(target.uid)
	if err := target.platform.Delete(c.Request.Context(), &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: target.namespace}}, client.Preconditions{UID: &uid}); err != nil && !apierrors.IsNotFound(err) {
		succeedAccepted(c, gin.H{"phase": appv1.SessionPhaseExpired, "message": "the session ended; cleanup will be retried"})
		return
	}
	succeed(c, gin.H{
		"phase":     appv1.SessionPhaseExpired,
		"namespace": target.namespace,
		"message":   "the sandbox was deleted and the session ended",
	})
}

// writeSessionStatus records a session's status on the pivot.
func writeSessionStatus(ctx context.Context, session appv1.AgentSession, status appv1.AgentSessionStatus) error {
	pivotClient, err := pivot()
	if err != nil {
		return err
	}
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		current := &appv1.AgentSession{}
		key := types.NamespacedName{Namespace: session.Namespace, Name: session.Name}
		if err := pivotClient.Direct().Get(ctx, key, current); err != nil {
			return err
		}
		if current.UID != session.UID || current.Status.Phase != appv1.SessionPhaseReady {
			return fmt.Errorf("session identity or phase changed")
		}
		current.Status = status
		return pivotClient.Direct().Status().Update(ctx, current)
	})
}

func int32Ptr(value int32) *int32 { return &value }

func int64Ptr(value int64) *int64 { return &value }
