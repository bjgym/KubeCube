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
	"fmt"
	"os"
	"path/filepath"
)

// BundleDirEnv names the directory the installer artefacts are staged into.
//
// The pivot serves its own files rather than pointing a target cluster at a
// shared download host, because an enterprise install has no route to that host
// and a host that is reachable is one more thing an install depends on. The
// directory is an environment variable rather than a constant so a local run
// from the workspace can point at the checkout, and so an operator can mount a
// fresh set without rebuilding the image.
const BundleDirEnv = "KUBECUBE_INSTALL_BUNDLE_DIR"

// DefaultBundleDir is where the cube image stages the artefacts. The path is
// fixed in the image's Dockerfile; changing one means changing the other.
const DefaultBundleDir = "/opt/kubecube/install"

// Artifact is one file the bootstrap command needs.
type Artifact struct {
	// Name is the file name under the bundle directory and the last segment of
	// the path it is served at.
	Name string

	// ContentType is what the response declares, which is what makes `curl … | bash`
	// do what a person expects rather than print a file to the terminal.
	ContentType string

	// Required reports whether the bootstrap cannot proceed without it. It
	// exists so a partial bundle answers with the file that is missing rather
	// than with a script that fails on the target host halfway through.
	Required bool
}

// Artifacts is the set one bootstrap needs, in the order the script asks for
// them. It is a list rather than four constants because the handler, the
// preflight check and the script's own manifest all have to agree, and one list
// is the only way to keep them from drifting.
var Artifacts = []Artifact{
	{Name: "manifests.tar.gz", ContentType: "application/gzip", Required: true},
	{Name: "kubecube-chart.tar.gz", ContentType: "application/gzip", Required: true},
	{Name: "member-bootstrap.sh", ContentType: "text/x-shellscript; charset=utf-8", Required: true},
}

// Dir answers the directory artefacts are read from.
//
// The environment wins over the image default, and a relative value is resolved
// against the working directory: a local run that stages a bundle in the
// checkout should not have to write to /opt.
func Dir() string {
	if v := os.Getenv(BundleDirEnv); v != "" {
		if abs, err := filepath.Abs(v); err == nil {
			return abs
		}
		return v
	}
	return DefaultBundleDir
}

// ArtifactPath answers the path of one artifact.
//
// The name is joined to the directory rather than used bare, and the join is
// cleaned: a name arriving from a request must not be able to walk out of the
// directory. Callers that look a name up in Artifacts never pass one that could,
// but this is the function that turns a name into a path, so it is where the
// rule belongs.
func ArtifactPath(name string) (string, error) {
	if name == "" {
		return "", fmt.Errorf("an artifact name is required")
	}
	clean := filepath.Clean(filepath.Join(Dir(), name))
	if filepath.Dir(clean) != Dir() {
		return "", fmt.Errorf("artifact %q resolves outside the bundle directory", name)
	}
	return clean, nil
}

// Find answers the artifact with this name, and whether it exists on disk.
//
// It is asked before a token is redeemed: a command that mints a credential and
// then fails to serve the script leaves a used token and a half-run install.
func Find(name string) (Artifact, string, error) {
	for _, a := range Artifacts {
		if a.Name != name {
			continue
		}
		path, err := ArtifactPath(name)
		if err != nil {
			return a, "", err
		}
		if _, err := os.Stat(path); err != nil {
			return a, path, fmt.Errorf("the bootstrap artifact %q is not staged in %v: %v", name, Dir(), err)
		}
		return a, path, nil
	}
	return Artifact{}, "", fmt.Errorf("%q is not a bootstrap artifact", name)
}

// Missing answers the required artifacts that are not staged, so a pivot can
// say what its bundle lacks instead of handing out a script that will fail on
// the target host.
func Missing() []string {
	out := make([]string, 0)
	for _, a := range Artifacts {
		if !a.Required {
			continue
		}
		path, err := ArtifactPath(a.Name)
		if err != nil {
			out = append(out, a.Name)
			continue
		}
		if _, err := os.Stat(path); err != nil {
			out = append(out, a.Name)
		}
	}
	return out
}
