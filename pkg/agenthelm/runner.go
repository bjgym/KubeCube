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

package agenthelm

import (
	"context"
	"fmt"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"

	"helm.sh/helm/v3/pkg/action"
	"helm.sh/helm/v3/pkg/chart"
)

// MemberAccess is the credential one Helm write runs under. It is the
// executor's own configuration: the platform impersonates the person who
// landed the change, so the member cluster decides the write with that person's
// RBAC rather than the platform's.
type MemberAccess struct {
	// Config is the impersonated member configuration. It must name a user; a
	// configuration without one is refused by the runner rather than run as
	// the platform's own identity.
	Config *rest.Config

	// Discovery and Mapper resolve kinds for Helm's own client. They are
	// required: a runner that guessed a kind's scope would decide which objects
	// Helm may create without reading the cluster.
	Discovery discovery.CachedDiscoveryInterface
	Mapper    meta.RESTMapper
}

// HelmRunner performs one reviewed Helm write against one member cluster.
//
// Access is a function rather than a value so the credential is built only
// after the executor's re-check passed, and so the cluster comes from the
// binding the review approved rather than from the caller.
type HelmRunner struct {
	Access func(ref ReleaseRef, executor string) (MemberAccess, error)

	// Driver is the Helm storage driver. Empty means Helm's default (Secret),
	// which is what this package's release reader also reads.
	Driver string

	// Timeout bounds one action. Zero means DefaultActionTimeout.
	Timeout time.Duration
}

// DefaultActionTimeout bounds one Helm write. A write that has not finished in
// this window is reported as failed rather than left running unobserved.
const DefaultActionTimeout = 5 * time.Minute

// Run performs the reviewed operation. Every branch executes the content the
// executor reviewed: an upgrade renders the reviewed target's chart with the
// reviewed values, a rollback names the reviewed target revision, and an
// uninstall removes the release the plan was computed for.
func (h HelmRunner) Run(ctx context.Context, exec Execution) error {
	if exec.Plan == nil {
		return fmt.Errorf("the Helm write carries no reviewed plan")
	}
	if exec.Executor == "" {
		return fmt.Errorf("the Helm write names no executor, so there is no identity to run as")
	}
	if exec.Plan.Operation != exec.Operation {
		return fmt.Errorf("the plan is for %q and the write is %q", exec.Plan.Operation, exec.Operation)
	}
	if err := exec.Binding.Validate(); err != nil {
		return err
	}
	if h.Access == nil {
		return ErrNoRunner
	}
	ref := exec.Binding.Ref()

	access, err := h.Access(ref, exec.Executor)
	if err != nil {
		return fmt.Errorf("building the executor's member credential: %w", err)
	}
	if access.Config == nil {
		return fmt.Errorf("the executor's member credential is empty for %s", ref)
	}
	if access.Config.Impersonate.UserName != exec.Executor {
		return fmt.Errorf("the member credential does not act as %q, so the write would not run as the person who landed it", exec.Executor)
	}

	actionConfig, err := h.actionConfig(access, ref.Namespace)
	if err != nil {
		return err
	}

	timeout := h.Timeout
	if timeout <= 0 {
		timeout = DefaultActionTimeout
	}

	switch exec.Operation {
	case OperationUpgrade:
		return upgradeRelease(ctx, actionConfig, exec, timeout)
	case OperationRollback:
		return rollbackRelease(actionConfig, exec, timeout)
	case OperationUninstall:
		return uninstallRelease(actionConfig, exec, timeout)
	case OperationInstall:
		// An install needs a chart source this platform does not have. The
		// content validation refuses it too; refusing here as well keeps a
		// caller that reached the runner directly from inventing one.
		return fmt.Errorf("this platform has no controlled chart source, so it does not install new releases")
	default:
		return fmt.Errorf("the Helm operation %q is not one this runner implements", exec.Operation)
	}
}

func upgradeRelease(ctx context.Context, cfg *action.Configuration, exec Execution, timeout time.Duration) error {
	chartObject, err := reviewedChart(exec)
	if err != nil {
		return err
	}
	upgrade := action.NewUpgrade(cfg)
	upgrade.Namespace = exec.Binding.Namespace
	upgrade.Timeout = timeout
	upgrade.Wait = true
	upgrade.Atomic = true
	upgrade.MaxHistory = 10
	if _, err := upgrade.RunWithContext(ctx, exec.Binding.Name, chartObject, exec.Target.Config); err != nil {
		return fmt.Errorf("upgrading the Helm release %s: %w", exec.Binding.Ref(), err)
	}
	return nil
}

// reviewedChart is the chart the reviewed upgrade rendered. Executing the same
// chart object is what makes the executed result the reviewed one; a runner
// that read a chart from disk could execute a different one.
func reviewedChart(exec Execution) (*chart.Chart, error) {
	if exec.Target == nil {
		return nil, fmt.Errorf("the upgrade carries no target revision to render")
	}
	if exec.Target.ChartObject == nil {
		return nil, fmt.Errorf("the upgrade's target revision carries no chart, so the plan cannot be reproduced")
	}
	return exec.Target.ChartObject, nil
}

func rollbackRelease(cfg *action.Configuration, exec Execution, timeout time.Duration) error {
	if exec.Target == nil || exec.Target.Version <= 0 {
		return fmt.Errorf("the rollback carries no revision to return to")
	}
	rollback := action.NewRollback(cfg)
	rollback.Version = exec.Target.Version
	rollback.Timeout = timeout
	rollback.Wait = true
	rollback.CleanupOnFail = true
	if err := rollback.Run(exec.Binding.Name); err != nil {
		return fmt.Errorf("rolling back the Helm release %s to revision %d: %w", exec.Binding.Ref(), exec.Target.Version, err)
	}
	return nil
}

func uninstallRelease(cfg *action.Configuration, exec Execution, timeout time.Duration) error {
	uninstall := action.NewUninstall(cfg)
	uninstall.Timeout = timeout
	uninstall.Wait = true
	if _, err := uninstall.Run(exec.Binding.Name); err != nil {
		return fmt.Errorf("uninstalling the Helm release %s: %w", exec.Binding.Ref(), err)
	}
	return nil
}

func (h HelmRunner) actionConfig(access MemberAccess, namespace string) (*action.Configuration, error) {
	if namespace == "" {
		return nil, fmt.Errorf("the Helm write names no namespace, so it has no release to act on")
	}
	getter, err := restClientGetterOf(access, namespace)
	if err != nil {
		return nil, err
	}
	cfg := new(action.Configuration)
	if err := cfg.Init(getter, namespace, h.Driver, func(string, ...interface{}) {}); err != nil {
		return nil, fmt.Errorf("initializing Helm's action configuration: %w", err)
	}
	return cfg, nil
}

// helmClientGetter adapts one member credential to Helm's RESTClientGetter. It
// exists so a write runs on the exact configuration the executor's identity was
// built from, instead of Helm reading a kubeconfig file from disk.
type helmClientGetter struct {
	config *rest.Config
	loader clientcmd.ClientConfig
	mapper meta.RESTMapper
	disc   discovery.CachedDiscoveryInterface
}

func restClientGetterOf(access MemberAccess, namespace string) (*helmClientGetter, error) {
	if namespace == "" {
		return nil, fmt.Errorf("the Helm write names no namespace, so Helm would act in the wrong one")
	}
	if access.Discovery == nil {
		return nil, fmt.Errorf("the member credential has no discovery client, so Helm cannot plan its writes")
	}
	if access.Mapper == nil {
		return nil, fmt.Errorf("the member credential has no REST mapper, so Helm cannot decide an object's scope")
	}
	raw, err := apiConfigOf(access.Config, namespace)
	if err != nil {
		return nil, err
	}
	overrides := &clientcmd.ConfigOverrides{
		Context: clientcmdapi.Context{Namespace: namespace},
	}
	return &helmClientGetter{
		config: rest.CopyConfig(access.Config),
		loader: clientcmd.NewNonInteractiveClientConfig(raw, "", overrides, nil),
		mapper: access.Mapper,
		disc:   access.Discovery,
	}, nil
}

// apiConfigOf spells one rest.Config as the kubeconfig shape Helm's internals
// read. No file is written and no kubeconfig from the host is consulted.
func apiConfigOf(config *rest.Config, namespace string) (clientcmdapi.Config, error) {
	if config == nil || config.Host == "" {
		return clientcmdapi.Config{}, fmt.Errorf("the member credential names no host")
	}
	cluster := clientcmdapi.NewCluster()
	cluster.Server = config.Host
	cluster.CertificateAuthorityData = config.CAData
	cluster.CertificateAuthority = config.CAFile
	cluster.InsecureSkipTLSVerify = config.Insecure
	cluster.TLSServerName = config.ServerName
	auth := clientcmdapi.NewAuthInfo()
	auth.ClientCertificateData = config.CertData
	auth.ClientKeyData = config.KeyData
	auth.Token = config.BearerToken
	auth.Impersonate = config.Impersonate.UserName
	auth.ImpersonateGroups = config.Impersonate.Groups
	auth.ImpersonateUserExtra = config.Impersonate.Extra
	context := clientcmdapi.NewContext()
	context.Cluster = "member"
	context.AuthInfo = "executor"
	context.Namespace = namespace
	return clientcmdapi.Config{
		Clusters:       map[string]*clientcmdapi.Cluster{"member": cluster},
		AuthInfos:      map[string]*clientcmdapi.AuthInfo{"executor": auth},
		Contexts:       map[string]*clientcmdapi.Context{"executor": context},
		CurrentContext: "executor",
	}, nil
}

// ToRESTConfig returns the impersonated configuration the write runs as.
func (g *helmClientGetter) ToRESTConfig() (*rest.Config, error) {
	return rest.CopyConfig(g.config), nil
}

// ToDiscoveryClient answers the discovery client this cluster was read with.
func (g *helmClientGetter) ToDiscoveryClient() (discovery.CachedDiscoveryInterface, error) {
	return g.disc, nil
}

// ToRESTMapper answers the kind mapper. Helm needs one to decide whether an
// object is namespaced; an unmapped kind is refused rather than assumed.
func (g *helmClientGetter) ToRESTMapper() (meta.RESTMapper, error) {
	return g.mapper, nil
}

// ToRawKubeConfigLoader answers the loader Helm's factory reads. It hands back
// the in-memory configuration and never touches the host's files.
func (g *helmClientGetter) ToRawKubeConfigLoader() clientcmd.ClientConfig {
	return g.loader
}
