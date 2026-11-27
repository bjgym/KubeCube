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

package agent

import (
	"context"
	"fmt"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

// lockRetryAfterSeconds is what a refused caller is told to wait. The holder is
// applying a manifest set, which is seconds of work, so the answer is not "never"
// but "not now".
const lockRetryAfterSeconds = 5

// errSandboxLocked reports that another mutation of the same sandbox is running.
var errSandboxLocked = fmt.Errorf("the sandbox is being changed by another request")

// sandboxLock serializes the mutations of one sandbox.
//
// It is a ConfigMap rather than a mutex because more than one process serves a
// session: the API server's uniqueness is what makes the claim atomic, and a
// process-local lock would serialize nothing across replicas. Creating the
// object is the claim; deleting it is the release.
type sandboxLock struct {
	client    client.Client
	namespace string
	name      string
}

// acquireSandboxLock claims the sandbox, returning errSandboxLocked when another
// request holds it.
func acquireSandboxLock(ctx context.Context, cli client.Client, namespace, sessionUID string) (*sandboxLock, error) {
	lock := &sandboxLock{client: cli, namespace: namespace, name: constants.SandboxLockName}

	claim := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      constants.SandboxLockName,
			Namespace: namespace,
			Labels:    map[string]string{constants.LabelSessionUID: sessionUID},
			Annotations: map[string]string{
				"kubecube.io/lock-holder": sessionUID,
				"kubecube.io/locked-at":   time.Now().UTC().Format(time.RFC3339),
			},
		},
		Data: map[string]string{
			"sessionUID": sessionUID,
			"lockedAt":   time.Now().UTC().Format(time.RFC3339),
		},
	}

	if err := cli.Create(ctx, claim); err != nil {
		if apierrors.IsAlreadyExists(err) {
			return nil, errSandboxLocked
		}
		return nil, fmt.Errorf("claiming the sandbox lock: %w", err)
	}
	return lock, nil
}

// release gives the sandbox back. A failure to delete is logged by the caller as
// a warning rather than returned: the write itself already happened, and a lock
// left behind is cleared by the controller once it is old enough.
func (l *sandboxLock) release(ctx context.Context) error {
	claim := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: l.name, Namespace: l.namespace}}
	if err := l.client.Delete(ctx, claim); err != nil && !apierrors.IsNotFound(err) {
		return fmt.Errorf("releasing the sandbox lock: %w", err)
	}
	return nil
}
