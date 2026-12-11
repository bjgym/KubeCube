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

package conversion

import (
	"fmt"
	"strconv"
	"strings"

	"k8s.io/apimachinery/pkg/version"
)

// VersionWindow is the range of Kubernetes minors the platform's test matrix
// covers, anchored at the minor the control plane vendors.
//
// It is a TESTING declaration, not a runtime gate. A cluster outside the
// window is still onboarded and still served — the resolver answers from
// whatever the cluster actually serves, and discovery works the same at any
// minor. What the window buys is honesty about evidence: inside it, every
// minor is exercised by the matrix suite; outside it, the platform says
// "tolerated, smoke-tested per release" instead of pretending the same
// guarantee. That is why the check warns and records rather than refuses:
// refusing an old cluster protects the declaration at the cost of the user.
type VersionWindow struct {
	// AnchoredMinor is the Kubernetes minor the control plane's own libraries
	// track — the vendored client-go's minor. The window extends back and
	// forward from here.
	AnchoredMinor int

	// Behind is how many minors before the anchor are tested.
	Behind int

	// Ahead is how many minors after the anchor are tested.
	Ahead int
}

// DefaultVersionWindow is the window the platform ships with: the vendored
// client-go's minor (27), six behind and zero ahead. The numbers live here and
// only here; a release that upgrades the vendored libraries or extends the
// test matrix changes this one declaration.
var DefaultVersionWindow = VersionWindow{AnchoredMinor: 27, Behind: 6, Ahead: 0}

// WindowOutOfRange is the status marker recorded on a cluster whose minor sits
// outside the declared window. It is a fact about evidence, not about health.
const WindowOutOfRange = "windowOutOfRange"

// OutOfWindow answers whether the given version sits outside the window, and
// the human-readable span the window covers, for the status reason.
func (w VersionWindow) OutOfWindow(info *version.Info) (bool, string) {
	span := fmt.Sprintf("1.%d..1.%d", w.AnchoredMinor-w.Behind, w.AnchoredMinor+w.Ahead)
	minor, err := ParseMinor(info)
	if err != nil {
		// An unparseable version is outside what the window can speak about,
		// which is the honest answer — but it is also not a number to reason
		// with, so the span is reported on its own.
		return true, span
	}
	return minor < w.AnchoredMinor-w.Behind || minor > w.AnchoredMinor+w.Ahead, span
}

// ParseMinor extracts the minor number from a version.Info. It accepts the
// forms discovery actually produces: "1.27" and "1.27+" (GKE), "v1.27.15" and
// the k0s "v1.27.15+k0s". Anything it cannot read is an error rather than a
// zero, so a caller never mistakes an unreadable version for 1.0.
func ParseMinor(info *version.Info) (int, error) {
	if info == nil {
		return 0, fmt.Errorf("no version reported")
	}
	return parseMinorString(info.Minor)
}

// parseMinorString reads a minor like "27", "27+" or "27-beta".
func parseMinorString(minor string) (int, error) {
	minor = strings.TrimSuffix(strings.TrimSpace(minor), "+")
	if idx := strings.IndexAny(minor, "-._"); idx >= 0 {
		minor = minor[:idx]
	}
	n, err := strconv.Atoi(minor)
	if err != nil {
		return 0, fmt.Errorf("cannot read minor from %q", minor)
	}
	return n, nil
}

// MinorFromGitVersion reads the minor out of a full version string like
// "v1.28.15+k0s", for callers holding only that.
func MinorFromGitVersion(gitVersion string) (int, error) {
	gitVersion = strings.TrimPrefix(strings.TrimSpace(gitVersion), "v")
	parts := strings.Split(gitVersion, ".")
	if len(parts) < 2 {
		return 0, fmt.Errorf("cannot read minor from %q", gitVersion)
	}
	return parseMinorString(parts[1])
}
