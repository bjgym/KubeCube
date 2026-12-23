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
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"helm.sh/helm/v3/pkg/chart"
	helmrelease "helm.sh/helm/v3/pkg/release"
	helmdriver "helm.sh/helm/v3/pkg/storage/driver"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientSetFake "k8s.io/client-go/kubernetes/fake"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/agenthelm"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/multicluster"
	mcfake "github.com/kubecube-io/kubecube/pkg/multicluster/client/fake"
	auditutils "github.com/kubecube-io/kubecube/pkg/utils/audit"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

type landingAuditCapture struct {
	eventName string
	eventBody string
	chain     auditutils.Chain
}

func newLandingAuditRouter(captured *landingAuditCapture) *gin.Engine {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(func(c *gin.Context) {
		if user := c.GetHeader("X-Test-User"); user != "" {
			c.Set(constants.UserName, user)
		}
		c.Next()
		if captured != nil {
			captured.eventName = c.GetString(auditutils.EventName)
			captured.eventBody = c.GetString(auditutils.EventRequestBody)
			captured.chain = auditutils.ChainFrom(c)
		}
	})
	NewHandler().AddApisTo(router)
	return router
}

func TestHelmLandingOutcomeMessagesAndReasons(t *testing.T) {
	var none *helmLandingOutcome
	if got := none.message("alice"); got != "landed by alice" {
		t.Errorf("nil message = %q, want landed by alice", got)
	}
	if got := none.reason(); got != "Landed" {
		t.Errorf("nil reason = %q, want Landed", got)
	}
	if got := none.condition("alice"); got != "landed by alice" {
		t.Errorf("nil condition = %q, want landed by alice", got)
	}

	verified := &helmLandingOutcome{
		Operation:      agenthelm.OperationUpgrade,
		Release:        agenthelm.ReleaseRef{Cluster: testCluster, Namespace: testNamespace, Name: "frontend"},
		ReviewedDigest: "sha256:plan",
		ResultRevision: 4,
		ResultStatus:   "deployed",
		ResultVerified: true,
		Executor:       "reviewer-b",
	}
	if got := verified.message("reviewer-b"); !strings.Contains(got, "landed Helm upgrade of "+testNamespace+"/frontend") || !strings.Contains(got, "revision 4") {
		t.Errorf("verified message = %q, want operation, release and revision", got)
	}
	if got := verified.reason(); got != "HelmExecuted" {
		t.Errorf("verified reason = %q, want HelmExecuted", got)
	}
	if got := verified.condition("reviewer-b"); !strings.Contains(got, "landed by reviewer-b") || !strings.Contains(got, "revision 4") {
		t.Errorf("verified condition = %q, want executor and revision", got)
	}

	unverified := &helmLandingOutcome{
		Operation:    agenthelm.OperationUpgrade,
		Release:      verified.Release,
		ResultStatus: "executed, and the resulting revision could not be read back",
		Executor:     "reviewer-b",
	}
	if got := unverified.message("reviewer-b"); !strings.Contains(got, "could not be verified") {
		t.Errorf("unverified message = %q, want unverified warning", got)
	}
	if got := unverified.reason(); got != "HelmResultUnverified" {
		t.Errorf("unverified reason = %q, want HelmResultUnverified", got)
	}

	uninstalled := &helmLandingOutcome{
		Operation:      agenthelm.OperationUninstall,
		Release:        verified.Release,
		ResultStatus:   "uninstalled",
		ResultVerified: true,
		Executor:       "reviewer-b",
	}
	if got := uninstalled.message("reviewer-b"); !strings.Contains(got, "removed and verified") {
		t.Errorf("uninstall message = %q, want removal verification", got)
	}
}

func TestHelmLandingAuditRecordsActualOutcome(t *testing.T) {
	gin.SetMode(gin.TestMode)
	c, _ := gin.CreateTestContext(nil)
	change := changeRequestObject("alice")
	change.Spec.Source = appv1.ChangeSourceHelm
	change.Status.Requester = "alice"
	outcome := helmLandingOutcome{
		Operation:      agenthelm.OperationUpgrade,
		Release:        agenthelm.ReleaseRef{Cluster: testCluster, Namespace: testNamespace, Name: "frontend"},
		ReviewedDigest: "sha256:reviewed-plan",
		ContentName:    "helm-content-1",
		ContentUID:     "content-uid-1",
		TargetRevision: 3,
		ResultRevision: 4,
		ResultStatus:   "deployed",
		ResultVerified: true,
		Executor:       "reviewer-b",
	}
	helmSetLandingAudit(c, change, "reviewer-b", outcome)

	if got := c.GetString(auditutils.EventName); got != auditutils.LandChangeRequest.EventName {
		t.Fatalf("audit event = %q, want %q", got, auditutils.LandChangeRequest.EventName)
	}
	var record changeLandingAuditRecord
	if err := json.Unmarshal([]byte(c.GetString(auditutils.EventRequestBody)), &record); err != nil {
		t.Fatalf("decoding the landing audit body: %v", err)
	}
	if record.ChangeRequest != change.Name || record.LandedBy != "reviewer-b" || record.Phase != string(appv1.ChangeRequestPhaseApplied) {
		t.Errorf("audit record = %+v, want the landed change and executor", record)
	}
	if record.Helm == nil {
		t.Fatal("the Helm landing audit has no Helm outcome")
	}
	if record.Helm.Operation != string(agenthelm.OperationUpgrade) ||
		record.Helm.ResultRevision != 4 || !record.Helm.ResultVerified ||
		record.Helm.ResultStatus != "deployed" || record.Helm.ReviewedDigest != "sha256:reviewed-plan" ||
		record.Helm.ContentName != "helm-content-1" || record.Helm.Executor != "reviewer-b" {
		t.Errorf("Helm audit = %+v, want the actually executed outcome", record.Helm)
	}
	chain := auditutils.ChainFrom(c)
	if chain.RequestID != change.Name || chain.Result != "landed" || chain.ResultDigest != "sha256:reviewed-plan" {
		t.Errorf("audit chain = %+v, want request, result and reviewed digest", chain)
	}
	if chain.Target == nil || chain.Target.Kind != "HelmRelease" || chain.Target.Name != "frontend" {
		t.Errorf("audit chain target = %+v, want the Helm release", chain.Target)
	}
}

func TestHumanLandingAuditsAndRecordsTheLander(t *testing.T) {
	change := changeRequestObject("alice")
	change.Status.Phase = appv1.ChangeRequestPhaseAccepted
	startPlatform(t, []client.Object{groupObject(), change}, nil)
	withAuthorize(t, allowAll)

	captured := &landingAuditCapture{}
	path := "/api/v1/cube/changerequests/" + testNamespace + "/" + testChange + "/land"
	recorder := perform(newLandingAuditRouter(captured), http.MethodPost, path, "reviewer-b", nil)
	if recorder.Code != http.StatusAccepted {
		t.Fatalf("land = %d, want 202: %s", recorder.Code, recorder.Body.String())
	}
	if captured.eventName != auditutils.LandChangeRequest.EventName {
		t.Fatalf("audit event = %q, want %q", captured.eventName, auditutils.LandChangeRequest.EventName)
	}
	var record changeLandingAuditRecord
	if err := json.Unmarshal([]byte(captured.eventBody), &record); err != nil {
		t.Fatalf("decoding the landing audit body: %v", err)
	}
	if record.ChangeRequest != testChange || record.LandedBy != "reviewer-b" || record.Helm != nil {
		t.Errorf("manual landing audit = %+v, want the recorded lander without a Helm outcome", record)
	}
	stored := readChangeRequestObject(t)
	if stored.Status.Phase != appv1.ChangeRequestPhaseApplied || stored.Status.LandedBy != "reviewer-b" {
		t.Errorf("stored landing = %+v, want Applied by reviewer-b", stored.Status)
	}
}

func TestLandingClaimSerializesAndReleases(t *testing.T) {
	change := changeRequestObject("alice")
	change.Status.Phase = appv1.ChangeRequestPhaseAccepted
	startPlatform(t, []client.Object{groupObject(), change}, nil)
	ctx := context.Background()

	claimed, err := claimChangeLanding(ctx, change, "reviewer-b")
	if err != nil {
		t.Fatalf("first claim: %v", err)
	}
	if claimed.Status.Phase != appv1.ChangeRequestPhaseAccepted {
		t.Errorf("claim moved phase to %q, want Accepted", claimed.Status.Phase)
	}
	stored := readChangeRequestObject(t)
	claim := meta.FindStatusCondition(stored.Status.Conditions, landingConditionType)
	if claim == nil || claim.Reason != landingClaimReason || claim.Status != metav1.ConditionFalse || claim.Message != "landing by reviewer-b" {
		t.Fatalf("claim condition = %+v, want the in-flight claim by reviewer-b", claim)
	}
	if _, err := claimChangeLanding(ctx, change, "reviewer-c"); err == nil || !strings.Contains(err.Error(), "already being landed") {
		t.Fatalf("concurrent claim error = %v, want already being landed", err)
	}

	releaseChangeLandingClaim(ctx, change, "reviewer-b")
	stored = readChangeRequestObject(t)
	if claim := meta.FindStatusCondition(stored.Status.Conditions, landingConditionType); claim != nil {
		t.Fatalf("claim after release = %+v, want none", claim)
	}
	if _, err := claimChangeLanding(ctx, change, "reviewer-c"); err != nil {
		t.Fatalf("claim after release: %v", err)
	}
}

func TestCheckedStatusMutationRefusesStalePrecondition(t *testing.T) {
	change := changeRequestObject("alice")
	change.Status.Phase = appv1.ChangeRequestPhaseAccepted
	startPlatform(t, []client.Object{groupObject(), change}, nil)
	ctx := context.Background()
	calls := 0
	mutate := func(current *appv1.ChangeRequest) error {
		if current.Status.Phase != appv1.ChangeRequestPhaseAccepted {
			return fmt.Errorf("the change changed concurrently")
		}
		calls++
		current.Status.Phase = appv1.ChangeRequestPhaseApplied
		return nil
	}
	if _, err := mutateChangeRequestStatusChecked(ctx, change, mutate); err != nil {
		t.Fatalf("first checked mutation: %v", err)
	}
	if _, err := mutateChangeRequestStatusChecked(ctx, change, mutate); err == nil {
		t.Fatal("a stale checked mutation overwrote the newer phase")
	}
	if calls != 1 {
		t.Errorf("mutation ran %d times, want once", calls)
	}
	if stored := readChangeRequestObject(t); stored.Status.Phase != appv1.ChangeRequestPhaseApplied {
		t.Errorf("stored phase = %q, want Applied", stored.Status.Phase)
	}
}

func TestFailedHelmLandingSettlementDistinguishesRunnerStart(t *testing.T) {
	t.Run("pre-runner refusal releases the claim", func(t *testing.T) {
		change := changeRequestObject("alice")
		change.Status.Phase = appv1.ChangeRequestPhaseAccepted
		startPlatform(t, []client.Object{groupObject(), change}, nil)
		ctx := context.Background()
		if _, err := claimChangeLanding(ctx, change, "reviewer-b"); err != nil {
			t.Fatalf("claim: %v", err)
		}
		settleFailedHelmLanding(nil, change, "reviewer-b", helmLandingOutcome{RunnerStarted: false})
		stored := readChangeRequestObject(t)
		if claim := meta.FindStatusCondition(stored.Status.Conditions, landingConditionType); claim != nil {
			t.Fatalf("claim after pre-runner refusal = %+v, want none", claim)
		}
		if _, err := claimChangeLanding(ctx, change, "reviewer-c"); err != nil {
			t.Fatalf("reclaim after pre-runner refusal: %v", err)
		}
	})

	t.Run("runner error keeps the claim and requires manual verification", func(t *testing.T) {
		change := changeRequestObject("alice")
		change.Status.Phase = appv1.ChangeRequestPhaseAccepted
		startPlatform(t, []client.Object{groupObject(), change}, nil)
		ctx := context.Background()
		if _, err := claimChangeLanding(ctx, change, "reviewer-b"); err != nil {
			t.Fatalf("claim: %v", err)
		}
		outcome := helmLandingOutcome{
			Operation:     agenthelm.OperationUpgrade,
			Release:       agenthelm.ReleaseRef{Cluster: testCluster, Namespace: testNamespace, Name: "frontend"},
			Executor:      "reviewer-b",
			RunnerStarted: true,
		}
		settleFailedHelmLanding(nil, change, "reviewer-b", outcome)
		stored := readChangeRequestObject(t)
		if stored.Status.Phase != appv1.ChangeRequestPhaseAccepted || stored.Status.LandedBy != "" {
			t.Errorf("uncertain landing changed status = %+v, want Accepted without LandedBy", stored.Status)
		}
		claim := meta.FindStatusCondition(stored.Status.Conditions, landingConditionType)
		if claim == nil || claim.Status != metav1.ConditionFalse || claim.Reason != landingUncertainReason {
			t.Fatalf("uncertain claim = %+v, want false %s", claim, landingUncertainReason)
		}
		if !strings.Contains(claim.Message, "manual verification") || !strings.Contains(stored.Status.Message, "manual verification") {
			t.Errorf("uncertain record does not require manual verification: claim=%q message=%q", claim.Message, stored.Status.Message)
		}
		if _, err := claimChangeLanding(ctx, change, "reviewer-c"); err == nil || !strings.Contains(err.Error(), "manual verification") {
			t.Fatalf("reclaim after runner error = %v, want a manual-verification refusal", err)
		}
	})

	t.Run("uncertain audit does not claim the change was applied", func(t *testing.T) {
		gin.SetMode(gin.TestMode)
		c, _ := gin.CreateTestContext(nil)
		change := changeRequestObject("alice")
		change.Spec.Source = appv1.ChangeSourceHelm
		outcome := helmLandingOutcome{
			Operation:     agenthelm.OperationUpgrade,
			Release:       agenthelm.ReleaseRef{Cluster: testCluster, Namespace: testNamespace, Name: "frontend"},
			Executor:      "reviewer-b",
			RunnerStarted: true,
		}
		helmSetLandingUncertainAudit(c, change, "reviewer-b", outcome)
		var record changeLandingAuditRecord
		if err := json.Unmarshal([]byte(c.GetString(auditutils.EventRequestBody)), &record); err != nil {
			t.Fatalf("decoding uncertain audit: %v", err)
		}
		if record.Phase != string(appv1.ChangeRequestPhaseAccepted) || record.Outcome != "runner-result-uncertain" || record.LandedBy != "" {
			t.Errorf("uncertain audit = %+v, want Accepted with runner-result-uncertain and no lander", record)
		}
		if chain := auditutils.ChainFrom(c); chain.Result != "runner-result-uncertain" || chain.Decision != "uncertain" {
			t.Errorf("uncertain chain = %+v, want uncertain result", chain)
		}
	})
}

func helmReleaseSecretForTest(t *testing.T, name string, version int, uid string) *corev1.Secret {
	t.Helper()
	cs := clientSetFake.NewSimpleClientset()
	driver := helmdriver.NewSecrets(cs.CoreV1().Secrets(testNamespace))
	release := &helmrelease.Release{
		Name:      name,
		Namespace: testNamespace,
		Version:   version,
		Info:      &helmrelease.Info{Status: helmrelease.StatusDeployed},
		Chart:     &chart.Chart{Metadata: &chart.Metadata{Name: name, Version: "1.2.3"}},
		Config:    map[string]interface{}{},
		Manifest:  fmt.Sprintf("apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: frontend\n  namespace: %s\n", testNamespace),
	}
	key := agenthelm.StorageObjectName(name, version)
	if err := driver.Create(key, release); err != nil {
		t.Fatalf("storing the Helm release fixture: %v", err)
	}
	secret, err := cs.CoreV1().Secrets(testNamespace).Get(context.Background(), key, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("reading the Helm release fixture: %v", err)
	}
	secret.UID = types.UID(uid)
	return secret
}

func TestHelmWriteBackBindingUpdatesAndRemoves(t *testing.T) {
	t.Run("upgrade updates revision, chart and resources", func(t *testing.T) {
		group := groupObject()
		group.Spec.HelmBindings = []appv1.HelmReleaseBinding{{
			Cluster: testCluster, Namespace: testNamespace, Name: "frontend",
			UID: "old-release-uid", Revision: 1, ChartVersion: "0.9.0",
			Resources: []appv1.TargetObject{{APIVersion: "apps/v1", Kind: "Deployment", Namespace: testNamespace, Name: "old"}},
		}}
		change := changeRequestObject("alice")
		change.Spec.Source = appv1.ChangeSourceHelm
		startPlatform(t, []client.Object{group, change}, nil)

		secret := helmReleaseSecretForTest(t, "frontend", 2, "new-release-uid")
		member, err := multicluster.Interface().Get(testCluster)
		if err != nil {
			t.Fatalf("reading the member cluster: %v", err)
		}
		member.Client = mcfake.NewFakeClients(&mcfake.Options{
			Scheme:               testScheme(t),
			ClientSetRuntimeObjs: []runtime.Object{secret},
		})

		outcome := helmLandingOutcome{
			Operation:      agenthelm.OperationUpgrade,
			Release:        agenthelm.ReleaseRef{Cluster: testCluster, Namespace: testNamespace, Name: "frontend"},
			ResultRevision: 2,
			ResultStatus:   "deployed",
			ResultVerified: true,
			Executor:       "reviewer-b",
		}
		if err := helmWriteBackBinding(context.Background(), change, outcome); err != nil {
			t.Fatalf("binding writeback: %v", err)
		}
		stored := &appv1.ResourceGroup{}
		if err := clientOfPivot().Get(context.Background(), types.NamespacedName{Namespace: testNamespace, Name: testGroupName}, stored); err != nil {
			t.Fatalf("reading the group after writeback: %v", err)
		}
		if len(stored.Spec.HelmBindings) != 1 {
			t.Fatalf("bindings = %+v, want one", stored.Spec.HelmBindings)
		}
		binding := stored.Spec.HelmBindings[0]
		if binding.Revision != 2 || binding.ChartVersion != "1.2.3" || binding.UID != "new-release-uid" {
			t.Errorf("binding = %+v, want the landed revision, chart and storage UID", binding)
		}
		if len(binding.Resources) != 1 || binding.Resources[0].Kind != "Deployment" || binding.Resources[0].Name != "frontend" {
			t.Errorf("binding resources = %+v, want the landed Deployment/frontend", binding.Resources)
		}
	})

	t.Run("uninstall removes the binding", func(t *testing.T) {
		group := groupObject()
		group.Spec.HelmBindings = []appv1.HelmReleaseBinding{{
			Cluster: testCluster, Namespace: testNamespace, Name: "frontend", Revision: 1,
		}}
		change := changeRequestObject("alice")
		change.Spec.Source = appv1.ChangeSourceHelm
		startPlatform(t, []client.Object{group, change}, nil)

		outcome := helmLandingOutcome{
			Operation:      agenthelm.OperationUninstall,
			Release:        agenthelm.ReleaseRef{Cluster: testCluster, Namespace: testNamespace, Name: "frontend"},
			ResultStatus:   "uninstalled",
			ResultVerified: true,
			Executor:       "reviewer-b",
		}
		if err := helmWriteBackBinding(context.Background(), change, outcome); err != nil {
			t.Fatalf("uninstall binding writeback: %v", err)
		}
		stored := &appv1.ResourceGroup{}
		if err := clientOfPivot().Get(context.Background(), types.NamespacedName{Namespace: testNamespace, Name: testGroupName}, stored); err != nil {
			t.Fatalf("reading the group after uninstall writeback: %v", err)
		}
		if len(stored.Spec.HelmBindings) != 0 {
			t.Errorf("bindings after uninstall = %+v, want none", stored.Spec.HelmBindings)
		}
	})

	t.Run("unverified result leaves the binding unchanged", func(t *testing.T) {
		group := groupObject()
		group.Spec.HelmBindings = []appv1.HelmReleaseBinding{{
			Cluster: testCluster, Namespace: testNamespace, Name: "frontend", Revision: 1,
		}}
		change := changeRequestObject("alice")
		change.Spec.Source = appv1.ChangeSourceHelm
		startPlatform(t, []client.Object{group, change}, nil)

		outcome := helmLandingOutcome{
			Operation:      agenthelm.OperationUpgrade,
			Release:        agenthelm.ReleaseRef{Cluster: testCluster, Namespace: testNamespace, Name: "frontend"},
			ResultRevision: 2,
			ResultStatus:   "executed, and the resulting revision could not be read back",
			ResultVerified: false,
			Executor:       "reviewer-b",
		}
		if err := helmWriteBackBinding(context.Background(), change, outcome); err == nil {
			t.Fatal("an unverified landing updated the group binding")
		}
		stored := &appv1.ResourceGroup{}
		if err := clientOfPivot().Get(context.Background(), types.NamespacedName{Namespace: testNamespace, Name: testGroupName}, stored); err != nil {
			t.Fatalf("reading the group after refused writeback: %v", err)
		}
		if binding := stored.Spec.HelmBindings[0]; binding.Revision != 1 {
			t.Errorf("binding revision = %d, want unchanged 1", binding.Revision)
		}
	})
}
