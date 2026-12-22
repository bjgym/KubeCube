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

package strproc

import (
	"fmt"
	"regexp"
	"strconv"

	"github.com/kubecube-io/kubecube/pkg/clog"
	"k8s.io/apimachinery/pkg/api/resource"
)

func Str2int(str string) int {
	reg, err := regexp.Compile("[^Z0-9]+")
	if err != nil {
		clog.Error(err.Error())
		return 0
	}

	processedStr := reg.ReplaceAllString(str, "")

	i, err := strconv.Atoi(processedStr)
	if err != nil {
		clog.Error(err.Error())
		return 0
	}

	return i
}

const (
	Ki = "Ki" // 1*1024
	Mi = "Mi" // 1*1024*1024
	Gi = "Gi" // 1*1024*1024*1024
	Ti = "Ti" // 1*1024*1024*1024*1024
	Pi = "Pi" // 1*1024*1024*1024*1024*1024
	Ei = "Ei" // 1*1024*1024*1024*1024*1024*1024
)

// BinaryUnitConvert convert data by given expect unit.
func BinaryUnitConvert(data, expectUnit string) (float64, error) {
	q, err := resource.ParseQuantity(data)
	if err != nil {
		return 0, err
	}
	v := float64(q.Value())

	var res float64

	switch expectUnit {
	case Ki:
		res = v / 1024
	case Mi:
		res = v / (1024 * 1024)
	case Gi:
		res = v / (1024 * 1024 * 1024)
	case Ti:
		res = v / (1024 * 1024 * 1024 * 1024)
	case Pi:
		res = v / (1024 * 1024 * 1024 * 1024 * 1024)
	case Ei:
		res = v / (1024 * 1024 * 1024 * 1024 * 1024 * 1024)
	default:
		return 0, fmt.Errorf("not support binary unit \"%v\"", expectUnit)
	}

	return res, nil
}
