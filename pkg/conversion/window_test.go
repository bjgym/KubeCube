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
	"testing"

	"k8s.io/apimachinery/pkg/version"
)

func TestParseMinorPlain(t *testing.T) {
	n, err := ParseMinor(&version.Info{Major: "1", Minor: "27"})
	if err != nil || n != 27 {
		t.Fatalf("ParseMinor(1.27) = %v, %v; want 27, nil", n, err)
	}
}

func TestParseMinorGkeSuffix(t *testing.T) {
	n, err := ParseMinor(&version.Info{Major: "1", Minor: "27+"})
	if err != nil || n != 27 {
		t.Fatalf("ParseMinor(1.27+) = %v, %v; want 27, nil", n, err)
	}
}

func TestParseMinorFromGitVersion(t *testing.T) {
	n, err := MinorFromGitVersion("v1.28.15+k0s")
	if err != nil || n != 28 {
		t.Fatalf("MinorFromGitVersion(v1.28.15+k0s) = %v, %v; want 28, nil", n, err)
	}
}

func TestParseMinorUnreadableIsErrorNotZero(t *testing.T) {
	_, err := ParseMinor(&version.Info{Major: "1", Minor: "future-thing"})
	if err == nil {
		t.Fatalf("ParseMinor(unreadable) = nil error; an unreadable version must not read as zero")
	}
}

func TestDefaultWindowInside(t *testing.T) {
	out, span := DefaultVersionWindow.OutOfWindow(&version.Info{Major: "1", Minor: "23"})
	if out {
		t.Fatalf("1.23 should sit inside the default window (spans %s)", span)
	}
}

func TestDefaultWindowOutsideBothEnds(t *testing.T) {
	if out, _ := DefaultVersionWindow.OutOfWindow(&version.Info{Major: "1", Minor: "17"}); !out {
		t.Fatalf("1.17 is below the window and must be reported as out")
	}
	if out, _ := DefaultVersionWindow.OutOfWindow(&version.Info{Major: "1", Minor: "34"}); !out {
		t.Fatalf("1.34 is above the window and must be reported as out")
	}
}

func TestWindowSpanNamesTheTestedRange(t *testing.T) {
	_, span := DefaultVersionWindow.OutOfWindow(&version.Info{Major: "1", Minor: "17"})
	want := "1.21..1.27"
	if span != want {
		t.Fatalf("window span = %q, want %q", span, want)
	}
}
