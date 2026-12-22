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

package install

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

// One command downloads three files and then the credential. The credential is
// what spends the token; every download before it has to keep working, or the
// operator's command dies on its second file.
//
// This is a regression test for exactly that: the artifact route once marked the
// token used on the first download, so `curl` fetched the script and the pivot
// then refused the manifests, the chart and the credential. The unit tests on
// Redeem all passed while the feature was unusable end to end, which is why this
// test drives the routes instead of the rule.
func TestArtifactDownloadsDoNotSpendTheToken(t *testing.T) {
	gin.SetMode(gin.TestMode)

	// A bundle of one file per artifact, staged in a temporary directory.
	// `Find` refuses a name it does not know and an artifact that is not on
	// disk, so the staged directory has to carry every required file.
	dir := t.TempDir()
	for _, artifact := range Artifacts {
		if err := os.WriteFile(filepath.Join(dir, artifact.Name), []byte(artifact.Name), 0600); err != nil {
			t.Fatalf("cannot stage %v: %v", artifact.Name, err)
		}
	}
	t.Setenv(BundleDirEnv, dir)

	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	store := NewMemoryStore()
	h := &handler{store: store, now: func() time.Time { return now }, credentials: stubMinter{}}

	token, record, err := Mint("c1", "admin", time.Hour, now)
	if err != nil {
		t.Fatalf("cannot mint: %v", err)
	}
	if err := store.Save("c1", record); err != nil {
		t.Fatalf("cannot save: %v", err)
	}

	router := gin.New()
	h.AddPublicApisTo(router)

	// Every artifact in the order the bootstrap asks for them, with the same
	// token, each of which must succeed.
	for _, artifact := range Artifacts {
		path := "/api/v1/cube/install/bootstrap/" + artifact.Name +
			"?token=" + token.Secret + "&cluster=c1"
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != http.StatusOK {
			t.Fatalf("download of %v answered %d: %s", artifact.Name, w.Code, w.Body.String())
		}
	}

	// Downloads are over; the token must still be unspent, because nothing that
	// hands out access has happened yet.
	stored, _, err := store.Load("c1")
	if err != nil {
		t.Fatalf("cannot load: %v", err)
	}
	if stored.UsedAt != nil {
		t.Fatal("a download spent the token; the credential would then be refused")
	}
}

// stubMinter stands in for the ServiceAccount minter so the handler tests do not
// need a live apiserver.
type stubMinter struct{}

func (stubMinter) Mint(clusterName, pivotAPI string) (string, error) {
	return "apiVersion: v1\nclusters: []\n# " + clusterName, nil
}

// The command and the credential it downloads have to name the same pivot.
//
// They did not once, and the failure was invisible: the console built the command
// from the browser's host, the credential was built from PIVOT_CUBE_HOST, and an
// unconfigured pivot published a command carrying a credential for `x.x.x.x`.
// The operator saw a member that never appeared.
//
// The two addresses are still two: the member REGISTERS against the pivot's
// Kubernetes API server and REPORTS to cube's HTTPS port. This test pins the one
// that matters for the credential — the address written down at mint time, reused
// by a request that has no origin of its own — and asserts the credential dials
// the apiserver, because a ServiceAccount token presented to cube's console port
// answers 401.
func TestCredentialUsesTheAddressTheCommandRecorded(t *testing.T) {
	gin.SetMode(gin.TestMode)

	dir := t.TempDir()
	for _, artifact := range Artifacts {
		if err := os.WriteFile(filepath.Join(dir, artifact.Name), []byte(artifact.Name), 0600); err != nil {
			t.Fatalf("cannot stage %v: %v", artifact.Name, err)
		}
	}
	t.Setenv(BundleDirEnv, dir)
	// The chart's placeholder, which is what an unconfigured pivot carries.
	t.Setenv("PIVOT_CUBE_HOST", "x.x.x.x:30443")

	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	store := NewMemoryStore()
	recorder := &recordingMinter{}
	h := &handler{store: store, now: func() time.Time { return now }, credentials: recorder}

	// Mint as the console would: a request carrying the operator's origin, with
	// the username the auth middleware would have set. Calling the handler
	// directly keeps the test on the handler's own contract instead of
	// reproducing the middleware's plumbing.
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/api/v1/cube/install/token",
		strings.NewReader(`{"clusterName":"c1"}`))
	c.Request.Header.Set("Content-Type", "application/json")
	c.Request.Header.Set("Origin", "https://192.0.2.10:30444")
	c.Set(constants.UserName, "admin")
	h.mintToken(c)
	if w.Code != http.StatusOK {
		t.Fatalf("mint answered %d: %s", w.Code, w.Body.String())
	}

	body := mintResponse{}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("cannot read the mint response: %v", err)
	}
	// The placeholder must not have been published; the console's host is the
	// address proven reachable from where the operator is standing.
	if body.PivotAPI != "192.0.2.10:30443" {
		t.Fatalf("the command names %q, want the console's host", body.PivotAPI)
	}

	// Fetch the credential the way the target host's shell does: no origin, no
	// session, only the token.
	credPath := "/api/v1/cube/install/pivot-kubeconfig?token=" + body.Token + "&cluster=c1"
	w = httptest.NewRecorder()
	c, _ = gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, credPath, nil)
	h.getPivotKubeConfig(c)
	if w.Code != http.StatusOK {
		t.Fatalf("credential answered %d: %s", w.Code, w.Body.String())
	}

	// The credential is a Kubernetes credential, so it has to dial the API
	// server the platform recorded for itself, not the console's HTTPS port.
	if recorder.pivotAPI != body.PivotAPIServer {
		t.Errorf("the credential dials %q while the command's api-server is %q", recorder.pivotAPI, body.PivotAPIServer)
	}
	// And the two are genuinely different addresses, which is the point: one
	// takes a ServiceAccount token, the other takes the console's JWT.
	if body.PivotAPI == body.PivotAPIServer {
		t.Errorf("the reporting and registration addresses are both %q", body.PivotAPI)
	}
}

// recordingMinter remembers the address it was asked for, so the test can hold it
// against the one the command published.
type recordingMinter struct {
	pivotAPI string
}

func (r *recordingMinter) Mint(clusterName, pivotAPI string) (string, error) {
	r.pivotAPI = pivotAPI
	return "apiVersion: v1\nclusters: []\n# " + clusterName, nil
}

// The command the console prints has to survive the environments a real pivot
// comes in, not just the one it was first tested on.
//
// A pivot in `certs.mode: auto` serves a self-signed certificate, so the initial
// fetch needs `-k`; a console behind plain HTTP (frontend.tls.enabled false) must
// keep its http origin and port instead of the old `https://<host>:30444`
// fallback; and the member's image registry and tag travel in the command so an
// online install needs no hand-edited install.conf. The pipeline is wrapped in a
// subshell with pipefail so a failed curl is not reported as a successful install.
func TestMintedCommandCarriesTheConsoleOriginAndImages(t *testing.T) {
	gin.SetMode(gin.TestMode)

	dir := t.TempDir()
	for _, artifact := range Artifacts {
		if err := os.WriteFile(filepath.Join(dir, artifact.Name), []byte(artifact.Name), 0600); err != nil {
			t.Fatalf("cannot stage %v: %v", artifact.Name, err)
		}
	}
	t.Setenv(BundleDirEnv, dir)
	t.Setenv("PIVOT_CUBE_HOST", "192.0.2.10:30443")
	t.Setenv("KUBECUBE_IMAGE_REGISTRY", "192.0.2.10:30500")
	t.Setenv("KUBECUBE_IMAGE_PROJECT", "kubecube")
	t.Setenv("KUBECUBE_IMAGE_TAG", "onboard-1")

	now := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	store := NewMemoryStore()
	h := &handler{store: store, now: func() time.Time { return now }, credentials: stubMinter{}}

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/api/v1/cube/install/token",
		strings.NewReader(`{"clusterName":"c1"}`))
	c.Request.Header.Set("Content-Type", "application/json")
	c.Request.Header.Set("Origin", "http://console.corp:30080")
	c.Set(constants.UserName, "admin")
	h.mintToken(c)
	if w.Code != http.StatusOK {
		t.Fatalf("mint answered %d: %s", w.Code, w.Body.String())
	}

	body := mintResponse{}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("cannot read the mint response: %v", err)
	}
	if body.ConsoleOrigin != "http://console.corp:30080" {
		t.Errorf("ConsoleOrigin = %q, want the plain-HTTP origin unchanged", body.ConsoleOrigin)
	}
	for _, want := range []string{
		`set -o pipefail`,
		`curl -fsSLk "http://console.corp:30080/api/v1/cube/install/bootstrap/member-bootstrap.sh?token=`,
		`--console "http://console.corp:30080"`,
		`--image-registry "192.0.2.10:30500"`,
		`--image-project "kubecube"`,
		`--image-tag "onboard-1"`,
	} {
		if !strings.Contains(body.Command, want) {
			t.Errorf("command does not contain %q:\n%s", want, body.Command)
		}
	}
	if strings.HasPrefix(body.Command, "curl ") {
		t.Errorf("command is not wrapped to propagate a failed fetch: %s", body.Command)
	}
}
