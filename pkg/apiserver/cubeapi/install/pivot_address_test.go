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

package install

import "testing"

// The chart's default `global.nodeIP` is `x.x.x.x`, and treating it as an
// address is what published a command whose credential pointed at nothing. The
// symptom on the target host is "the member never appeared", which is the
// symptom of a dozen unrelated failures, so this check has to be right.
func TestIsConfiguredAddress(t *testing.T) {
	tests := []struct {
		name string
		host string
		want bool
	}{
		{"empty is not an address", "", false},
		{"whitespace is not an address", "   ", false},
		{"the chart's placeholder is not an address", "x.x.x.x", false},
		{"the placeholder with a port is not an address", "x.x.x.x:30443", false},
		{"uppercase placeholder is not an address", "X.X.X.X", false},
		{"a placeholder with a scheme is not an address", "https://x.x.x.x:30443", false},
		{"a real IPv4 address is an address", "10.211.55.5:30443", true},
		{"a bare IPv4 address is an address", "10.211.55.5", true},
		{"a hostname is an address", "pivot.corp:30443", true},
		{"a hostname that starts with x is an address", "xray.corp", true},
		{"a scheme is stripped before checking", "https://10.211.55.5:30443", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isConfiguredAddress(tt.host); got != tt.want {
				t.Errorf("isConfiguredAddress(%q) = %v, want %v", tt.host, got, tt.want)
			}
		})
	}
}

// The command and the registration credential must name the same pivot. They did
// not once: the command used the browser's host, the credential used
// PIVOT_CUBE_HOST, and an unconfigured pivot published a command carrying a
// credential for x.x.x.x. One resolver is what keeps them from disagreeing.
func TestPivotAddressPrefersTheConfiguredHost(t *testing.T) {
	// A configured host wins over the origin, because it is what an operator
	// set deliberately for exactly this purpose.
	t.Setenv("PIVOT_CUBE_HOST", "10.211.55.5:30443")
	if got := PivotAddress("https://console.corp:30444"); got != "10.211.55.5:30443" {
		t.Errorf("PivotAddress = %q, want the configured pivot host", got)
	}
}

// An unconfigured pivot must not publish the chart's placeholder. Falling back to
// the host the operator reached the console at is the address proven reachable
// from where they are standing.
func TestPivotAddressFallsBackToTheConsoleHost(t *testing.T) {
	t.Setenv("PIVOT_CUBE_HOST", "x.x.x.x:30443")
	if got := PivotAddress("https://10.211.55.5:30444"); got != "10.211.55.5:30443" {
		t.Errorf("PivotAddress = %q, want the console host on the API NodePort", got)
	}
}

// With neither a configured host nor an origin — a local run outside a chart —
// the answer is empty rather than a placeholder, and the caller reports it. An
// empty answer is a refusal someone can act on; a placeholder is a command that
// runs and fails later.
func TestPivotAddressAnswersNothingRatherThanAPlaceholder(t *testing.T) {
	t.Setenv("PIVOT_CUBE_HOST", "x.x.x.x:30443")
	for _, origin := range []string{"", "   "} {
		if got := PivotAddress(origin); got != "" {
			t.Errorf("PivotAddress(%q) = %q, want no address at all", origin, got)
		}
	}
}

// hostOf is what turns a console origin into a host, and the port handling is the
// part that goes wrong on an address that is not a plain host name.
func TestHostOf(t *testing.T) {
	tests := []struct {
		origin string
		want   string
	}{
		{"https://10.211.55.5:30444", "10.211.55.5"},
		{"http://10.211.55.5:30080", "10.211.55.5"},
		{"10.211.55.5:30444", "10.211.55.5"},
		{"console.corp", "console.corp"},
		{"  https://console.corp/  ", "console.corp"},
		{"", ""},
	}
	for _, tt := range tests {
		if got := hostOf(tt.origin); got != tt.want {
			t.Errorf("hostOf(%q) = %q, want %q", tt.origin, got, tt.want)
		}
	}
}
