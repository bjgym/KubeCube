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

import (
	"fmt"
	"net/http"
)

type ErrorInfo struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// ErrorInfoData is a refusal that also carries the machine-readable half of the
// answer.
//
// A refusal a caller can act on — "this object is outside your scope, and here
// is a scope that would reach it" — is worth more than a sentence, and a
// sentence cannot be parsed without guessing at its wording. The error itself
// stays two fields: every refusal in the tree is written as that value, and
// widening it would have rewritten all of them for the few that need a hint.
type ErrorInfoData struct {
	*ErrorInfo

	// Data is the structured half. Keys are the caller's contract, so they are
	// added deliberately rather than filled in ad hoc.
	Data map[string]interface{} `json:"data,omitempty"`
}

func New(errorInfo *ErrorInfo, params ...interface{}) *ErrorInfo {
	return &ErrorInfo{
		Code:    errorInfo.Code,
		Message: fmt.Sprintf(errorInfo.Message, params...),
	}
}

var (
	// common
	missingParam        = &ErrorInfo{http.StatusBadRequest, "Param %s is missing."}
	clusterNotFound     = &ErrorInfo{http.StatusBadRequest, "cluster %s not found."}
	invalidResourceType = &ErrorInfo{http.StatusBadRequest, "resource type param error."}
	invalidHttpMethod   = &ErrorInfo{http.StatusBadRequest, "not match http method."}
	badRequest          = &ErrorInfo{http.StatusBadRequest, "bad request. %s"}
	alreadyExist        = &ErrorInfo{http.StatusConflict, "resources %v already exist"}
	paramsInvalid       = &ErrorInfo{http.StatusBadRequest, "params invalid, %v"}
	// The first parameter is the parameter name, the second parameter is the parameter value, such as ID 111 already exists
	paramNotUnique      = &ErrorInfo{http.StatusBadRequest, "%s %s exists."}
	invalidParamValue   = &ErrorInfo{http.StatusBadRequest, "Param %s value invalid."}
	invalidBodyFormat   = &ErrorInfo{http.StatusBadRequest, "Body format invalid."}
	createResourceError = &ErrorInfo{http.StatusInternalServerError, "Create resource %s failed."}
	updateResourceError = &ErrorInfo{http.StatusInternalServerError, "Update resource %s failed."}
	getResourceError    = &ErrorInfo{http.StatusNotFound, "Get resource %s failed."}
	invalidFileType     = &ErrorInfo{http.StatusBadRequest, "File type invalid."}
	dealErrorType       = &ErrorInfo{http.StatusBadRequest, "deal fail, %v."}

	// auth
	authenticateError = &ErrorInfo{http.StatusUnauthorized, "Authenticate failed."}
	userNotExist      = &ErrorInfo{http.StatusBadRequest, "User not exist."}
	invalidToken      = &ErrorInfo{http.StatusUnauthorized, "Token invalid."}
	forbidden         = &ErrorInfo{http.StatusForbidden, "Forbidden."}
	ldapConnectError  = &ErrorInfo{http.StatusInternalServerError, "Connect to LDAP server failed."}
	passwordWrong     = &ErrorInfo{http.StatusUnauthorized, "Username or password is wrong."}
	userIsDisabled    = &ErrorInfo{http.StatusBadRequest, "User is disabled."}
)
