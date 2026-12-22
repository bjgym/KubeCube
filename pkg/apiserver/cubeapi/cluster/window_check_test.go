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

package cluster

import (
	"strings"
	"testing"

	clusterv1 "github.com/kubecube-io/kubecube/pkg/apis/cluster/v1"
	"github.com/kubecube-io/kubecube/pkg/conversion"
)

func TestCheckVersionWindowInsideAddsNoNote(t *testing.T) {
	c := &clusterv1.Cluster{}
	if note := checkVersionWindow(c, "v1.23.5"); note != "" {
		t.Fatalf("1.23 is inside the window; got note %q", note)
	}
	if len(c.Status.CapabilityNotes) != 0 {
		t.Fatalf("no note expected inside the window; got %v", c.Status.CapabilityNotes)
	}
}

func TestCheckVersionWindowBelowAddsNote(t *testing.T) {
	c := &clusterv1.Cluster{}
	note := checkVersionWindow(c, "v1.17.17")
	if note == "" {
		t.Fatalf("1.17 is below the window; a note was expected")
	}
	if !strings.Contains(note, conversion.WindowOutOfRange) {
		t.Fatalf("note must carry the marker %q; got %q", conversion.WindowOutOfRange, note)
	}
	if !strings.Contains(note, "v1.17.17") {
		t.Fatalf("note must name the version; got %q", note)
	}
	if len(c.Status.CapabilityNotes) != 1 || c.Status.CapabilityNotes[0] != note {
		t.Fatalf("note must be appended to status; got %v", c.Status.CapabilityNotes)
	}
}

func TestCheckVersionWindowAboveAddsNote(t *testing.T) {
	c := &clusterv1.Cluster{}
	if note := checkVersionWindow(c, "v1.34.1+k0s"); note == "" {
		t.Fatalf("1.34 is above the window; a note was expected")
	}
}

func TestCheckVersionWindowEmptyVersionIsSilent(t *testing.T) {
	c := &clusterv1.Cluster{}
	if note := checkVersionWindow(c, ""); note != "" {
		t.Fatalf("no version stated, no check possible; got note %q", note)
	}
	if len(c.Status.CapabilityNotes) != 0 {
		t.Fatalf("an unchecked cluster must not carry a note; got %v", c.Status.CapabilityNotes)
	}
}

func TestCheckVersionWindowUnreadableRecordsTheFact(t *testing.T) {
	c := &clusterv1.Cluster{}
	note := checkVersionWindow(c, "future-thing")
	if note == "" {
		t.Fatalf("an unreadable version is a fact; a note was expected")
	}
	if !strings.Contains(note, "could not read a minor") {
		t.Fatalf("note must say the version was unreadable; got %q", note)
	}
}

func TestRegistrationGitVersionFromProfile(t *testing.T) {
	c := &clusterv1.Cluster{}
	if got := registrationGitVersion(c); got != "" {
		t.Fatalf("no profile, no version; got %q", got)
	}
	c.Status.CapabilityProfile = &clusterv1.CapabilityProfile{
		ServerVersion: &clusterv1.VersionInfo{GitVersion: "v1.17.17"},
	}
	if got := registrationGitVersion(c); got != "v1.17.17" {
		t.Fatalf("profile's gitVersion must answer; got %q", got)
	}
}
