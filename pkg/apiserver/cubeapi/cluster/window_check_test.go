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
