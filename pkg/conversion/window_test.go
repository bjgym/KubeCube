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
