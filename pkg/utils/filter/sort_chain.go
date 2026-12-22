/*
Copyright 2022 KubeCube Authors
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

package filter

import (
	"sort"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/kubecube-io/kubecube/pkg/clog"
)

type SortParam struct {
	sortName  string
	sortOrder string
	sortFunc  string
}

func SortHandler(items []unstructured.Unstructured, param *SortParam) ([]unstructured.Unstructured, error) {
	if len(items) == 0 {
		return items, nil
	}
	if len(param.sortFunc) == 0 || len(param.sortName) == 0 {
		return items, nil
	}
	sort.Slice(items, func(i, j int) bool {
		getStringFunc := func(items []unstructured.Unstructured, i int, j int) (string, string, error) {
			si, err := GetDeepValue(items[i], param.sortName)
			if err != nil {
				clog.Warn("get sort value error, err: %s", err)
				return "", "", err
			}
			if len(si) > 1 {
				clog.Warn("not support array value, val: %s", si)
				return "", "", err
			}
			sj, err := GetDeepValue(items[j], param.sortName)
			if err != nil {
				clog.Warn("get sort value error, err: %s", err)
				return "", "", err
			}
			if len(sj) > 1 {
				clog.Warn("not support array value, val: %s", sj)
				return "", "", err
			}
			before := si[0]
			after := sj[0]
			return before, after, nil
		}
		switch param.sortFunc {
		case "string":
			before, after, err := getStringFunc(items, i, j)
			if err != nil {
				return false
			}
			if param.sortOrder == "asc" {
				return strings.Compare(before, after) != 1
			} else {
				return strings.Compare(before, after) == 1
			}
		case "time":
			before, after, err := getStringFunc(items, i, j)
			if err != nil {
				return false
			}
			ti, err := time.ParseInLocation("2006-01-02T15:04:05Z", before, time.UTC)
			if err != nil {
				clog.Warn("parse time error, time %s, err: %s", before, err.Error())
				return false
			}
			tj, err := time.ParseInLocation("2006-01-02T15:04:05Z", after, time.UTC)
			if err != nil {
				clog.Warn("parse time error, time %s, err: %s", after, err.Error())
				return false
			} else if param.sortOrder == "asc" {
				return ti.Before(tj)
			} else {
				return ti.After(tj)
			}
		case "number":
			ni := GetDeepFloat64(items[i], param.sortName)
			nj := GetDeepFloat64(items[j], param.sortName)
			if param.sortOrder == "asc" {
				return ni < nj
			} else if param.sortOrder == "desc" {
				return ni > nj
			} else {
				return ni < nj
			}
		default:
			before, after, err := getStringFunc(items, i, j)
			if err != nil {
				return false
			}
			if param.sortOrder == "asc" {
				return strings.Compare(before, after) != 1
			} else {
				return strings.Compare(before, after) == 1
			}
		}
	})
	return items, nil
}
