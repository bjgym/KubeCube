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
	"fmt"
	"time"

	"github.com/gin-gonic/gin"
	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	app "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	agentmw "github.com/kubecube-io/kubecube/pkg/apiserver/middlewares/agent"
	"github.com/kubecube-io/kubecube/pkg/sandbox"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

func liveSandbox(s *app.AgentSession) bool {
	now := time.Now()
	return s.WantsSandbox() && s.DeletionTimestamp == nil && s.Status.Phase == app.SessionPhaseReady && s.Status.SandboxNamespaceUID != "" && s.Status.ExpiresAt != nil && now.Before(s.Status.ExpiresAt.Time) && (s.Status.SandboxExpiresAt == nil || now.Before(s.Status.SandboxExpiresAt.Time))
}
func readSealedChange(ctx context.Context, c *app.ChangeRequest) (*sandbox.Snapshot, error) {
	cli, err := pivot()
	if err != nil {
		return nil, err
	}
	return sandbox.ReadSnapshot(ctx, cli.Direct(), c)
}
func discardOrphan(ctx context.Context, cli client.Client, c *app.ChangeRequest) {
	ref := c.Spec.Evidence.ChangeRef
	if ref == nil || ref.UID == "" {
		return
	}
	if !apierrors.IsNotFound(cli.Get(ctx, client.ObjectKeyFromObject(c), &app.ChangeRequest{})) {
		return
	}
	uid := types.UID(ref.UID)
	_ = cli.Delete(ctx, &core.Secret{ObjectMeta: metav1.ObjectMeta{Name: ref.Name, Namespace: ref.Namespace}}, client.Preconditions{UID: &uid})
}

const humanSandbox = "human-sandbox-operation"

// Check the live handoff under the same lock used for apply and validation.
func checkSandboxWriter(c *gin.Context, t *sandboxTarget) error {
	cli, err := pivot()
	if err != nil {
		return err
	}
	s := &app.AgentSession{}
	if err := cli.Direct().Get(c.Request.Context(), client.ObjectKeyFromObject(&t.session), s); err != nil {
		return err
	}
	if !liveSandbox(s) || s.UID != t.session.UID || s.Status.SandboxNamespaceUID != t.uid {
		return fmt.Errorf("sandbox access ended")
	}
	manual := s.Annotations[sandbox.Takeover] == "true"
	if c.GetBool(humanSandbox) != manual {
		return fmt.Errorf("sandbox control changed; refresh before writing")
	}
	return nil
}

// Human actions have an independent UI authorization check and then enter the
// same sandbox handlers and lock as MCP, with no token issuance.
func (h *Handler) sandboxConsole(c *gin.Context) {
	user, ok := requireCaller(c)
	if !ok {
		return
	}
	ctx := c.Request.Context()
	s, addr, ok := getSessionObject(ctx, c, requestCluster(c), c.Param("namespace"), c.Param("name"))
	if !ok {
		return
	}
	if s.Spec.Owner.User != user || !liveSandbox(s) || s.Annotations[sandbox.ReplicaSelection] == "" {
		fail(c, 403, "an active replica sandbox owned by the caller is required")
		return
	}
	verb := constants.GetVerb
	if c.Request.Method == "POST" {
		verb = constants.PatchVerb
	}
	if !authorizeNow(c, s.Spec.GroupRef.Cluster, user, verb, addr.MemberNamespace, "agentsessions", "") {
		return
	}
	member, err := sandboxPlatformClientOf(s.Spec.GroupRef.Cluster)
	if err != nil || sandbox.CheckIsolation(ctx, member, s) != nil {
		fail(c, 409, "沙箱隔离条件已变化，访问已停止")
		return
	}
	c.Set(agentmw.ContextAgentSession, *s)
	c.Set(humanSandbox, true)
	if c.Request.Method == "POST" {
		switch c.Param("action") {
		case "apply":
			applySandboxChangeSet(c)
			return
		case "validate":
			validateSandboxChange(c)
			return
		case "smoke":
			runSandboxSmokeTest(c)
			return
		case "propose":
			proposeChange(c)
			return
		case "takeover", "release":
		default:
			fail(c, 400, "unknown sandbox action")
			return
		}
	}
	t, ok := sandboxTargetOf(c, app.ToolValidateChange)
	if !ok {
		return
	}
	cli, err := pivot()
	if err != nil {
		fail(c, 500, "%s", err.Error())
		return
	}
	if c.Request.Method == "POST" {
		lock, err := acquireSandboxLock(ctx, t.client, t.namespace, string(s.UID))
		if err != nil {
			fail(c, 409, "%s", err.Error())
			return
		}
		defer releaseSandboxLock(c, lock)
		if c.Param("action") == "takeover" {
			s.Annotations[sandbox.Takeover] = "true"
		} else {
			if _, err := workspace(ctx, t); err != nil {
				fail(c, 409, "%s", err.Error())
				return
			}
			delete(s.Annotations, sandbox.Takeover)
		}
		if err := cli.Direct().Update(ctx, s); err != nil {
			fail(c, 409, "%s", err.Error())
			return
		}
		succeed(c, gin.H{"manual": s.Annotations[sandbox.Takeover] == "true"})
		return
	}
	w, err := workspace(ctx, t)
	if err != nil {
		fail(c, 409, "%s", err.Error())
		return
	}
	b, err := sandbox.LoadBaseline(ctx, cli.Direct(), s)
	if err != nil {
		fail(c, 409, "%s", err.Error())
		return
	}
	for i := range b.Items {
		b.Items[i].Original = nil
		b.Items[i].Initial = nil
	}
	sets := &core.ConfigMapList{}
	if err := t.platform.List(ctx, sets, client.InNamespace(t.namespace), client.MatchingLabels{sandbox.ChangeSetLabel: constants.TrueStr}); err != nil {
		fail(c, 409, "%s", err.Error())
		return
	}
	var history []gin.H
	for _, cm := range sets.Items {
		history = append(history, gin.H{"name": cm.Name, "phase": cm.Data["phase"], "time": cm.CreationTimestamp, "results": cm.Data["results"]})
	}
	var verified gin.H
	if p, err := readProof(ctx, t); err == nil && p.ValidatedAt != nil {
		if _, digest, err := w.Select(p.Keys); err == nil && p.Digest == digest {
			verified = gin.H{"keys": p.Keys, "digest": p.Digest, "validatedAt": p.ValidatedAt, "job": p.Job}
		}
	}
	succeed(c, gin.H{"workspace": w, "replicas": b.Items, "manual": s.Annotations[sandbox.Takeover] == "true", "history": history, "validation": verified, "smokeTests": s.Status.SmokeTests})
}

func removeSandboxResource(c *gin.Context, t *sandboxTarget, body sandboxRequestBody) {
	lock, ok := lockSandbox(c, t)
	if !ok {
		return
	}
	defer releaseSandboxLock(c, lock)
	ctx := c.Request.Context()
	w, err := workspace(ctx, t)
	if err != nil {
		fail(c, 409, "%s", err)
		return
	}
	for i := range w.Resources {
		o := &w.Resources[i]
		if o.GetKind()+"/"+o.GetName() != body.Remove || string(o.GetUID()) != body.UID {
			continue
		}
		if t.kinds.Refuses(o.GroupVersionKind()) || o.GetDeletionTimestamp() != nil || o.GetNamespace() != t.namespace {
			fail(c, 403, "sandbox object is unavailable")
			return
		}
		uid, rv := o.GetUID(), o.GetResourceVersion()
		record, err := recordChangeSet(ctx, t.client, t.namespace, string(t.session.UID), t.uid, []unstructured.Unstructured{*o}, changeSetPhaseApplying)
		if err != nil {
			fail(c, 409, "%s", err)
			return
		}
		err = t.client.Delete(ctx, o, client.Preconditions{UID: &uid, ResourceVersion: &rv})
		result := objectResult{APIVersion: o.GetAPIVersion(), Kind: o.GetKind(), Name: o.GetName(), Namespace: t.namespace, Status: "Deleted"}
		phase := changeSetPhaseApplied
		if err != nil {
			phase = changeSetPhaseFailed
			result.Status = "Failed"
			result.Message = err.Error()
		}
		if e := finishChangeSet(ctx, t.client, record, phase, []objectResult{result}); e != nil {
			fail(c, 500, "recording deletion: %s", e)
			return
		}
		if err != nil {
			fail(c, 409, "%s", err)
			return
		}
		succeed(c, result)
		return
	}
	fail(c, 409, "sandbox resource absent or replaced")
}
