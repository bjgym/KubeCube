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

package errcode

import "fmt"

var (
	InvalidBodyFormat      = New(invalidBodyFormat)
	InvalidFileType        = New(invalidFileType)
	InvalidResourceTypeErr = New(invalidResourceType)
	InvalidHttpMethod      = New(invalidHttpMethod)
)

func CustomReturn(code int, format string, params ...interface{}) *ErrorInfo {
	return &ErrorInfo{
		Code:    code,
		Message: fmt.Sprintf(format, params...),
	}
}

func CreateResourceError(resourceType string) *ErrorInfo {
	return New(createResourceError, resourceType)
}
func UpdateResourceError(resourceType string) *ErrorInfo {
	return New(updateResourceError, resourceType)
}
func GetResourceError(resourceType string) *ErrorInfo {
	return New(getResourceError, resourceType)
}

func ClusterNotFoundError(clusterName string) *ErrorInfo {
	return New(clusterNotFound, clusterName)
}

func DealError(err error) *ErrorInfo {
	return New(dealErrorType, err.Error())
}

func BadRequest(err error) *ErrorInfo {
	if err == nil {
		return New(badRequest, "")
	}
	return New(badRequest, err.Error())
}

func AlreadyExist(resource interface{}) *ErrorInfo {
	return New(alreadyExist, resource)
}

func ParamsInvalid(err error) *ErrorInfo {
	return New(paramsInvalid, err)
}

func ParamsMissing(param string) *ErrorInfo {
	return New(missingParam, param)
}
