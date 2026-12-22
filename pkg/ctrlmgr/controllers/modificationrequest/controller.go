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

// Package modificationrequest enforces the two bounds a human approval cannot
// hold open indefinitely: the absolute decision deadline and the lease on the
// single execution claim.
//
// The controller never executes a request. It records a denial (TimedOut) when
// nobody reached quorum before the deadline, and it records Unknown when an
// Executing claim stopped reporting before a result was written. The final
// approval handler performs the write and records its result; this controller
// only makes the absence of that result explicit.
package modificationrequest

import (
	"context"
	"net/http"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/retry"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	auditmw "github.com/kubecube-io/kubecube/pkg/apiserver/middlewares/audit"
	"github.com/kubecube-io/kubecube/pkg/ctrlmgr/options"
	"github.com/kubecube-io/kubecube/pkg/modification"
	"github.com/kubecube-io/kubecube/pkg/requestregistry"
	auditutils "github.com/kubecube-io/kubecube/pkg/utils/audit"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

// ExecutionLease is how long an Executing claim may run without recording a
// result before the controller declares the outcome unknown. The final
// approval handler's member call is bounded well inside this lease.
const ExecutionLease = 45 * time.Second

//+kubebuilder:rbac:groups=app.kubecube.io,resources=modificationrequests,verbs=create;delete;get;list;patch;update;watch
//+kubebuilder:rbac:groups=app.kubecube.io,resources=modificationrequests/status,verbs=get;patch;update
//+kubebuilder:rbac:groups=app.kubecube.io,resources=modificationapprovalpolicies,verbs=create;delete;get;list;patch;update;watch

// Reconciler enforces deadlines and execution-claim leases.
type Reconciler struct {
	client.Client

	// Now and Lease are optional overrides for tests.
	Now   func() time.Time
	Lease time.Duration

	// Audit receives the detached timeout/expiry audit event. When nil the
	// controller posts it through the shared audit sender (a no-op when no
	// audit service is configured). Tests inject a recorder here.
	Audit func(*auditmw.Event)
}

func (r *Reconciler) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *Reconciler) lease() time.Duration {
	if r.Lease > 0 {
		return r.Lease
	}
	return ExecutionLease
}

// Reconcile moves a pending request to TimedOut at its deadline, or a stale
// Executing claim to Unknown after its lease.
func (r *Reconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	request := &appv1.ModificationRequest{}
	if err := r.Get(ctx, req.NamespacedName, request); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if !request.DeletionTimestamp.IsZero() {
		return ctrl.Result{}, nil
	}

	now := r.now()
	switch request.Status.Phase {
	case appv1.ModificationRequestPhasePendingUser, appv1.ModificationRequestPhasePendingAuthority:
		if request.Status.DecisionDeadline == nil {
			return ctrl.Result{}, nil
		}
		if !now.Before(request.Status.DecisionDeadline.Time) {
			if err := r.timeOut(ctx, req.NamespacedName); err != nil {
				return ctrl.Result{}, err
			}
			return ctrl.Result{}, nil
		}
		return ctrl.Result{RequeueAfter: request.Status.DecisionDeadline.Time.Sub(now)}, nil

	case appv1.ModificationRequestPhaseExecuting:
		if request.Status.Execution == nil {
			return ctrl.Result{}, nil
		}
		started := request.Status.Execution.StartedAt
		if started == nil {
			// A claim without a start time is malformed; the webhook refuses
			// it, and a record that predates the rule is still made safe by
			// treating its lease as expired.
			if err := r.expireExecution(ctx, req.NamespacedName); err != nil {
				return ctrl.Result{}, err
			}
			return ctrl.Result{}, nil
		}
		expires := started.Time.Add(r.lease())
		if !now.Before(expires) {
			if err := r.expireExecution(ctx, req.NamespacedName); err != nil {
				return ctrl.Result{}, err
			}
			return ctrl.Result{}, nil
		}
		return ctrl.Result{RequeueAfter: expires.Sub(now)}, nil

	default:
		return ctrl.Result{}, nil
	}
}

// timeOut records a pending request as TimedOut unless a human decision
// reached the ledger first.
func (r *Reconciler) timeOut(ctx context.Context, key types.NamespacedName) error {
	changed := false
	var timedOut *appv1.ModificationRequest
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		request := &appv1.ModificationRequest{}
		if err := r.Get(ctx, key, request); err != nil {
			return client.IgnoreNotFound(err)
		}
		if request.Status.Phase != appv1.ModificationRequestPhasePendingUser &&
			request.Status.Phase != appv1.ModificationRequestPhasePendingAuthority {
			return nil
		}
		if request.Status.DecisionDeadline == nil || r.now().Before(request.Status.DecisionDeadline.Time) {
			return nil
		}
		request.Status.Phase = appv1.ModificationRequestPhaseTimedOut
		request.Status.Message = "the decision deadline passed before the required approvals were reached"
		request.Status.ObservedGeneration = request.Generation
		if err := r.Status().Update(ctx, request); err != nil {
			return err
		}
		timedOut = request.DeepCopy()
		changed = true
		return nil
	})
	if err != nil {
		return err
	}
	if changed {
		r.auditTimeout(key, timedOut)
		requestregistry.Notify(key.Name)
	}
	return nil
}

// expireExecution records Unknown for a claim that stopped reporting. A
// result already recorded by the handler is never overwritten.
func (r *Reconciler) expireExecution(ctx context.Context, key types.NamespacedName) error {
	changed := false
	var expired *appv1.ModificationRequest
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		request := &appv1.ModificationRequest{}
		if err := r.Get(ctx, key, request); err != nil {
			return client.IgnoreNotFound(err)
		}
		if request.Status.Phase != appv1.ModificationRequestPhaseExecuting || request.Status.Execution == nil {
			return nil
		}
		if request.Status.Execution.FinishedAt != nil {
			return nil
		}
		now := metav1.NewTime(r.now())
		request.Status.Phase = appv1.ModificationRequestPhaseUnknown
		request.Status.Message = "the execution claim stopped reporting before a result was recorded; the outcome is unknown"
		request.Status.Execution.Outcome = appv1.ModificationExecutionOutcomeUnknown
		request.Status.Execution.FinishedAt = &now
		request.Status.Execution.Message = request.Status.Message
		request.Status.ObservedGeneration = request.Generation
		if err := r.Status().Update(ctx, request); err != nil {
			return err
		}
		expired = request.DeepCopy()
		changed = true
		return nil
	})
	if err != nil {
		return err
	}
	if changed {
		r.auditExecutionExpired(key, expired)
		requestregistry.Notify(key.Name)
	}
	return nil
}

func (r *Reconciler) recordAudit(event *auditmw.Event) {
	if event == nil {
		return
	}
	if r.Audit != nil {
		r.Audit(event)
		return
	}
	auditmw.SendDetached(event)
}

func (r *Reconciler) auditTimeout(key types.NamespacedName, request *appv1.ModificationRequest) {
	if request == nil {
		return
	}
	now := r.now()
	record := modification.NewAuditRecord("timeout", request)
	record.Actor = "controller"
	record.Outcome = "timedout"
	record.Reason = request.Status.Message
	record.Message = request.Status.Message
	record.SetAction("timeout", "controller", 0, false, now, request.Spec.RequestDigest, request.Status.Message)
	r.recordAudit(&auditmw.Event{
		EventName:         auditutils.TimeoutModificationRequest.EventName,
		EventType:         constants.EventTypeInternal,
		RequestMethod:     "INTERNAL",
		ResponseStatus:    http.StatusOK,
		Url:               "/internal/modificationrequests/" + key.Namespace + "/" + key.Name,
		SourceIpAddress:   "controller",
		UserAgent:         "KubeCube/controller",
		SessionUID:        record.SessionUID,
		GroupUID:          record.GroupUID,
		RequestID:         record.RequestID,
		Tool:              record.Tool,
		Decision:          "timeout",
		ArgsHash:          record.ArgsDigest,
		Result:            string(request.Status.Phase),
		RequestParameters: record.JSON(),
		ResourceReports:   []auditmw.Resource{{ResourceType: "modificationrequest", ResourceName: request.Name}},
	})
}

func (r *Reconciler) auditExecutionExpired(key types.NamespacedName, request *appv1.ModificationRequest) {
	if request == nil {
		return
	}
	now := r.now()
	record := modification.NewAuditRecord("expire", request)
	record.Actor = "controller"
	record.Outcome = "unknown"
	record.Reason = request.Status.Message
	record.Message = request.Status.Message
	record.SetAction("expire", "controller", 0, false, now, request.Spec.RequestDigest, request.Status.Message)
	r.recordAudit(&auditmw.Event{
		EventName:         auditutils.ExpireModificationRequest.EventName,
		EventType:         constants.EventTypeInternal,
		RequestMethod:     "INTERNAL",
		ResponseStatus:    http.StatusOK,
		Url:               "/internal/modificationrequests/" + key.Namespace + "/" + key.Name,
		SourceIpAddress:   "controller",
		UserAgent:         "KubeCube/controller",
		SessionUID:        record.SessionUID,
		GroupUID:          record.GroupUID,
		RequestID:         record.RequestID,
		Tool:              record.Tool,
		Decision:          "unknown",
		ArgsHash:          record.ArgsDigest,
		Result:            string(request.Status.Phase),
		RequestParameters: record.JSON(),
		ResourceReports:   []auditmw.Resource{{ResourceType: "modificationrequest", ResourceName: request.Name}},
	})
}

// SetupWithManager sets up the controller with the Manager.
func SetupWithManager(mgr ctrl.Manager, _ *options.Options) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&appv1.ModificationRequest{}).
		Complete(&Reconciler{Client: mgr.GetClient()})
}
