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

package strslice

import (
	"reflect"
	"testing"
)

func TestContainsString(t *testing.T) {
	type args struct {
		slice []string
		s     string
	}
	tests := []struct {
		name string
		args args
		want bool
	}{
		{
			name: "contain",
			args: args{slice: []string{"a", "b"}, s: "a"},
			want: true,
		},
		{
			name: "not contain",
			args: args{slice: []string{"a", "b", "c"}, s: "d"},
			want: false,
		},
		{
			name: "nil contain nothing",
			args: args{slice: nil, s: "a"},
			want: false,
		},
		{
			name: "empty contain nothing",
			args: args{slice: []string{}, s: "a"},
			want: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ContainsString(tt.args.slice, tt.args.s); got != tt.want {
				t.Errorf("ContainsString() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestInsertString(t *testing.T) {
	type args struct {
		slice []string
		s     string
	}
	tests := []struct {
		name string
		args args
		want []string
	}{
		{
			name: "dup",
			args: args{slice: []string{"a", "b"}, s: "a"},
			want: []string{"a", "b"},
		},
		{
			name: "not dup",
			args: args{slice: []string{"a", "b"}, s: "c"},
			want: []string{"a", "b", "c"},
		},
		{
			name: "insert to nil",
			args: args{slice: nil, s: "a"},
			want: []string{"a"},
		},
		{
			name: "insert to empty",
			args: args{slice: []string{}, s: "a"},
			want: []string{"a"},
		},
		{
			name: "insert empty",
			args: args{slice: []string{"a", "b"}, s: ""},
			want: []string{"a", "b", ""},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := InsertString(tt.args.slice, tt.args.s); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("InsertString() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestRemoveString(t *testing.T) {
	type args struct {
		slice []string
		s     string
	}
	tests := []struct {
		name       string
		args       args
		wantResult []string
	}{
		{
			name:       "remove exist",
			args:       args{slice: []string{"a", "b", "c"}, s: "a"},
			wantResult: []string{"b", "c"},
		},
		{
			name:       "remove not exist",
			args:       args{slice: []string{"a", "b"}, s: "c"},
			wantResult: []string{"a", "b"},
		},
		{
			name:       "remove empty",
			args:       args{slice: []string{"a", "b"}, s: ""},
			wantResult: []string{"a", "b"},
		},
		{
			name:       "remove from nil",
			args:       args{slice: nil, s: "a"},
			wantResult: []string{},
		},
		{
			name:       "remove from empty",
			args:       args{slice: []string{}, s: "a"},
			wantResult: []string{},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if gotResult := RemoveString(tt.args.slice, tt.args.s); !reflect.DeepEqual(gotResult, tt.wantResult) {
				t.Errorf("RemoveString() = %v, want %v", gotResult, tt.wantResult)
			}
		})
	}
}

func TestRepeatString(t *testing.T) {
	type args struct {
		slice []string
	}
	tests := []struct {
		name       string
		args       args
		wantResult bool
	}{
		{
			name:       "have repeat str in last",
			args:       args{slice: []string{"a", "b", "c", "a"}},
			wantResult: true,
		},
		{
			name:       "have repeat str in middle",
			args:       args{slice: []string{"a", "b", "a", "c"}},
			wantResult: true,
		},
		{
			name:       "have no repeat str string",
			args:       args{slice: []string{"a", "b", "c"}},
			wantResult: false,
		},
		{
			name:       "slice nil",
			args:       args{slice: nil},
			wantResult: false,
		},
		{
			name:       "slice empty",
			args:       args{slice: []string{}},
			wantResult: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if gotResult := IsRepeatString(tt.args.slice); !reflect.DeepEqual(gotResult, tt.wantResult) {
				t.Errorf("RepeatString() = %v, want %v", gotResult, tt.wantResult)
			}
		})
	}
}
