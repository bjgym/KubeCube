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

package helmsource

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"helm.sh/helm/v3/pkg/registry"
)

const testMetadata = "apiVersion: v2\nname: web\nversion: 1.2.0\nappVersion: v2\n"
const testValues = "image:\n  repository: example/web\n  tag: release\n"
const testOverrides = "image:\n  tag: dev\n"

func makePackage(t *testing.T, files map[string]string) []byte {
	t.Helper()
	buf := &bytes.Buffer{}
	gz := gzip.NewWriter(buf)
	tw := tar.NewWriter(gz)
	for name, data := range files {
		require.NoError(t, tw.WriteHeader(&tar.Header{Name: name, Size: int64(len(data)), Mode: 0600}))
		_, err := tw.Write([]byte(data))
		require.NoError(t, err)
	}
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())
	return buf.Bytes()
}

func chartPackage(t *testing.T) []byte {
	return makePackage(t, map[string]string{"web/Chart.yaml": testMetadata, "web/values.yaml": testValues, "web/values-dev.yaml": testOverrides})
}

func TestResolveOffline(t *testing.T) {
	ctx := context.Background()
	repo := Repository{Name: "demo", Type: "offline", Data: chartPackage(t)}
	catalog, err := Browse(ctx, repo, Auth{}, Selection{})
	require.NoError(t, err)
	require.Len(t, catalog.Charts, 1)
	require.Equal(t, "web", catalog.Charts[0].Name)
	a, err := Resolve(ctx, repo, Auth{}, Selection{Chart: "web", Version: "1.2.0", ValuesFile: "values-dev.yaml"})
	require.NoError(t, err)
	require.Equal(t, map[string]interface{}{"repository": "example/web", "tag": "dev"}, a.Values["image"])
	require.Equal(t, digest(repo.Data), a.Selection.Digest)
	data, err := json.Marshal(a)
	require.NoError(t, err)
	require.NotContains(t, string(data), "example/web")
	for _, q := range []Selection{{Repo: "other"}, {Chart: "missing"}, {Version: "1.3.0"}, {Digest: "bad"}, {ValuesFile: "../values-dev.yaml"}, {ValuesFile: "Chart.yaml"}, {ValuesFile: "values-not-found.yaml"}} {
		_, err = Resolve(ctx, repo, Auth{}, q)
		require.Error(t, err)
	}
}

func TestPackageRestrictions(t *testing.T) {
	for _, name := range []string{"../outside", "web/../settings", "web/charts/vendor.tgz", "web/subdir\\file", "web/charts/other/charts/broken.tgz"} {
		p := makePackage(t, map[string]string{"web/Chart.yaml": testMetadata, name: "bad"})
		_, err := loadPackage(p)
		require.Error(t, err, name)
	}
	_, err := loadPackage(make([]byte, maxPackage+1))
	require.ErrorIs(t, err, errLimit)
}

func TestRepositoryValidation(t *testing.T) {
	for _, raw := range []string{"http://charts.example", "file:///work", "https://alice:pw@git.example/chart", "https://git.example/%2e%2e/in", "https://git.example/team/../project", "https://git.example/project?token=abc", "https://git.example/chart#branch"} {
		require.ErrorIs(t, Validate(Repository{Type: "git", URL: raw}), errURL)
	}
	require.NoError(t, Validate(Repository{Type: "git", URL: "https://git.example:8443/a/repo.git"}))
	require.NoError(t, Validate(Repository{Type: "oci", URL: "oci://harbor.example/retail/web"}))
	require.Error(t, Validate(Repository{Type: "oci", URL: "oci://harbor.example/retail/web:v1"}))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := Browse(ctx, Repository{Type: "https", URL: "https://charts.example/"}, Auth{}, Selection{})
	require.ErrorIs(t, err, context.Canceled)
}

// No remote repositories or machine credentials are needed. Trust only the
// fixture certificate in these serial tests and restore the original transport.
func fixture(t *testing.T, h http.HandlerFunc) string {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	saved := http.DefaultTransport
	http.DefaultTransport = srv.Client().Transport
	t.Cleanup(func() { http.DefaultTransport = saved; srv.Close() })
	return srv.URL
}

func TestHTTPSIndex(t *testing.T) {
	data := chartPackage(t)
	endpoint := fixture(t, func(w http.ResponseWriter, r *http.Request) {
		name, password, ok := r.BasicAuth()
		if !ok || name != "reader" || password != "sample" {
			w.WriteHeader(401)
			return
		}
		switch r.URL.Path {
		case "/stable/index.yaml":
			fmt.Fprintf(w, `apiVersion: v1
entries:
  web:
    - name: web
      version: 1.0.0
      urls: ["web-1.tgz"]
      digest: 0123
    - name: web
      version: 1.2.0
      appVersion: v2
      urls: ["pkgs/web-2.tgz"]
      digest: %q
    - name: web
      version: 1.3.0
      urls: ["../forbidden.tgz"]
`, strings.TrimPrefix(digest(data), "sha256:"))
		case "/stable/pkgs/web-2.tgz", "/stable/web-1.tgz":
			w.Write(data)
		default:
			http.NotFound(w, r)
		}
	})
	repo := Repository{Type: "https", Name: "stable", URL: endpoint + "/stable/"}
	auth := Auth{Username: "reader", Password: "sample"}
	ctx := context.Background()
	c, err := Browse(ctx, repo, auth, Selection{})
	require.NoError(t, err)
	require.Len(t, c.Charts, 2)
	require.Equal(t, "1.2.0", c.Charts[0].Version)
	require.Equal(t, "v2", c.Charts[0].AppVersion)
	a, err := Resolve(ctx, repo, auth, Selection{Chart: "web", Version: "1.2.0"})
	require.NoError(t, err)
	require.Equal(t, digest(data), a.Selection.Digest)
	_, err = Resolve(ctx, repo, auth, Selection{Chart: "web", Version: "1.0.0"})
	require.ErrorIs(t, err, errChanged)
}

func TestRedirectBoundaries(t *testing.T) {
	foreign := fixture(t, func(http.ResponseWriter, *http.Request) {
		t.Error("unexpected request to another local server")
	})
	for _, location := range []string{foreign + "/index.yaml", "http://localhost/index.yaml", "../private/index.yaml", "/%2e%2e/index.yaml"} {
		endpoint := fixture(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", location)
			w.WriteHeader(http.StatusFound)
		})
		repo := Repository{Type: "https", URL: endpoint + "/charts"}
		_, err := Browse(context.Background(), repo, Auth{Username: "reader", Password: "fixture"}, Selection{})
		require.Error(t, err)
	}
}

func TestOCIRegistry(t *testing.T) {
	data := chartPackage(t)
	var origin string
	origin = fixture(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" && r.URL.Query().Get("scope") == "repository:team/web:pull" {
			fmt.Fprint(w, `{"token":"fixture"}`)
			return
		}
		if r.Header.Get("Authorization") != "Bearer fixture" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="`+origin+`/token",service="test"`)
			w.WriteHeader(401)
			return
		}
		switch r.URL.Path {
		case "/v2/team/web/tags/list":
			fmt.Fprint(w, `{"tags":["latest","1.2.0"]}`)
		case "/v2/team/web/manifests/1.2.0":
			fmt.Fprintf(w, `{"schemaVersion":2,"config":{"mediaType":%q},"layers":[{"mediaType":%q,"size":%d,"digest":%q}]}`, registry.ConfigMediaType, registry.ChartLayerMediaType, len(data), digest(data))
		case "/v2/team/web/blobs/" + digest(data):
			w.Write(data)
		default:
			http.NotFound(w, r)
		}
	})
	repo := Repository{Name: "team", Type: "oci", URL: "oci://" + strings.TrimPrefix(origin, "https://") + "/team/web"}
	ctx := context.Background()
	c, err := Browse(ctx, repo, Auth{}, Selection{})
	require.NoError(t, err)
	require.Len(t, c.Charts, 1)
	a, err := Resolve(ctx, repo, Auth{}, Selection{Chart: "web", Version: c.Charts[0].Version})
	require.NoError(t, err)
	require.Equal(t, digest(data), a.Selection.Digest)
}

func TestGitMetadataAndImmutableRead(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary required")
	}
	ctx := context.Background()
	g := gitClient{dir: t.TempDir()}
	run := func(args ...string) string {
		t.Helper()
		result, err := g.run(ctx, "", 1<<16, args...)
		require.NoError(t, err, strings.Join(args, " "))
		return strings.TrimSpace(string(result))
	}
	run("init", "-q", "--template=")
	const dir = "deploy/charts/web"
	write := func(file, data string) {
		t.Helper()
		dst := filepath.Join(g.dir, file)
		require.NoError(t, os.MkdirAll(filepath.Dir(dst), 0700))
		require.NoError(t, os.WriteFile(dst, []byte(data), 0600))
	}
	commit := func() string {
		run("add", ".")
		run("-c", "user.name=Test", "-c", "user.email=t@example.test", "commit", "-m", "test")
		return run("rev-parse", "HEAD")
	}
	write("Chart.yaml", testMetadata)
	write(dir+"/Chart.yaml", testMetadata)
	write(dir+"/values.yaml", testValues)
	write(dir+"/values-dev.yaml", testOverrides)
	write(dir+"/.helmignore", "ignored.txt\n")
	write(dir+"/ignored.txt", "ignored")
	first := commit()
	t.Run("HTTPS", func(t *testing.T) { testGitHTTPS(t, g.dir, first) })
	_, err := g.tree(ctx, run("rev-parse", "HEAD^{tree}"))
	require.ErrorIs(t, err, errRef)
	raw := []byte(fmt.Sprintf("ref: refs/heads/main\tHEAD\n%s\trefs/heads/main\n%s\trefs/tags/stable\n%s\trefs/tags/stable^{}\n", first, strings.Repeat("a", 40), first))
	for _, q := range []Selection{{}, {RefType: "tag", Ref: "stable"}, {RefType: "commit", Ref: first}} {
		c, err := refCatalog(raw, q)
		require.NoError(t, err)
		require.Equal(t, first, c.Commit)
	}
	for _, q := range []Selection{{RefType: "commit", Ref: "--help"}, {Commit: "not-a-sha"}, {RefType: "branch", Ref: "missing"}} {
		_, err := refCatalog(raw, q)
		require.Error(t, err)
	}
	c, err := refCatalog(raw, Selection{})
	require.NoError(t, err)
	cat, _, err := g.read(ctx, c, Selection{}, false)
	require.NoError(t, err)
	require.Len(t, cat.Charts, 2)
	require.Equal(t, ".", cat.Charts[0].Path)
	require.Equal(t, dir, cat.Charts[1].Path)
	require.ElementsMatch(t, []string{"values.yaml", "values-dev.yaml"}, cat.Charts[1].ValuesFiles)
	_, a, err := g.read(ctx, c, Selection{Path: dir, ValuesFile: "values-dev.yaml"}, true)
	require.NoError(t, err)
	require.Equal(t, first, a.Selection.Commit)
	require.Equal(t, map[string]interface{}{"repository": "example/web", "tag": "dev"}, a.Values["image"])
	for _, f := range a.Chart.Raw {
		require.NotEqual(t, "ignored.txt", f.Name)
	}
	write(dir+"/values-dev.yaml", "image:\n  tag: changed\n")
	next := commit()
	newRefs := []byte(strings.ReplaceAll(string(raw), first, next))
	_, err = refCatalog(newRefs, Selection{Commit: first})
	require.ErrorIs(t, err, errChanged)
	locked, err := refCatalog(newRefs, a.Selection)
	require.NoError(t, err)
	_, same, err := g.read(ctx, locked, a.Selection, true)
	require.NoError(t, err)
	require.Equal(t, a.Selection, same.Selection)
	c.Commit = next
	_, _, err = g.read(ctx, c, a.Selection, true)
	require.ErrorIs(t, err, errChanged)
	_, _, err = g.read(ctx, c, Selection{Path: "../"}, true)
	require.ErrorIs(t, err, errSelection)
}

// Serve Git's smart HTTP protocol over loopback with a private test CA.
func testGitHTTPS(t *testing.T, repo, first string) {
	auth := Auth{Username: "reader", Password: "fixture"}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, password, ok := r.BasicAuth()
		if !ok || user != auth.Username || password != auth.Password {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		args := []string{"upload-pack", "--stateless-rpc"}
		switch r.URL.Path {
		case "/web.git/info/refs":
			w.Header().Set("Content-Type", "application/x-git-upload-pack-advertisement")
			fmt.Fprint(w, "001e# service=git-upload-pack\n0000")
			args = append(args, "--advertise-refs")
		case "/web.git/git-upload-pack":
			w.Header().Set("Content-Type", "application/x-git-upload-pack-result")
		default:
			http.NotFound(w, r)
			return
		}
		cmd := exec.CommandContext(r.Context(), "git", append(args, filepath.Join(repo, ".git"))...)
		cmd.Stdin = r.Body
		cmd.Stdout = w
		if err := cmd.Run(); err != nil {
			t.Errorf("git upload-pack: %v", err)
		}
	}))
	defer srv.Close()
	ctx := context.Background()
	client := gitClient{dir: t.TempDir(), auth: auth}
	ca := filepath.Join(client.dir, "fixture.pem")
	require.NoError(t, os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600))
	_, err := client.run(ctx, "", 1<<16, "init", "--bare", "--quiet", "--template=")
	require.NoError(t, err)
	_, err = client.run(ctx, "", 1<<16, "config", "http.sslCAInfo", ca)
	require.NoError(t, err)
	c, err := client.fetch(ctx, srv.URL+"/web.git", Selection{})
	require.NoError(t, err)
	require.Equal(t, first, c.Commit)
	_, a, err := client.read(ctx, c, Selection{Path: "."}, true)
	require.NoError(t, err)
	require.Equal(t, "web", a.Selection.Chart)
}
