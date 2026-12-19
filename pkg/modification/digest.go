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

package modification

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
)

// RequestDigest binds the immutable decision inputs: the request name, the
// pinned target, the typed operation and the server-generated preview. The
// admission webhook recomputes it so a status-only or API-bypassing writer
// cannot rewrite what a person was shown while keeping the stored digest.
func RequestDigest(name string, target appv1.ModificationTarget, op appv1.ModificationOperation, preview appv1.ModificationPreview, requested *metav1.Duration) (string, error) {
	doc := struct {
		Name             string                      `json:"name"`
		Target           appv1.ModificationTarget    `json:"target"`
		Operation        appv1.ModificationOperation `json:"operation"`
		Preview          appv1.ModificationPreview   `json:"preview"`
		RequestedTimeout *metav1.Duration            `json:"requestedTimeout,omitempty"`
	}{name, target, op, preview, requested}
	data, err := json.Marshal(doc)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}
