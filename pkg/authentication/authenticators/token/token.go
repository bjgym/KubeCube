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

package token

import (
	"fmt"
	"net/http"
	"strings"

	"k8s.io/api/authentication/v1beta1"

	"github.com/kubecube-io/kubecube/pkg/authentication/authenticators/jwt"
	"github.com/kubecube-io/kubecube/pkg/clog"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

func GetTokenFromReq(req *http.Request) (string, error) {
	// get token from header
	var bearerToken = req.Header.Get(constants.AuthorizationHeader)
	if bearerToken == "" {
		clog.Debug("get bearer token from header is empty")
		// get token from cookie
		cookie, err := req.Cookie(constants.AuthorizationHeader)
		if err != nil {
			return "", err
		}
		bearerToken = cookie.Value
		if bearerToken == "" {
			clog.Warn("get bearer token from cookie is empty")
			return "", nil
		}
	}

	// parse bearer token
	var parts []string
	if strings.Contains(bearerToken, " ") {
		parts = strings.Split(bearerToken, " ")
	} else {
		parts = strings.Split(bearerToken, "+")
	}

	if len(parts) < 2 || !strings.EqualFold(parts[0], jwt.BearerTokenPrefix) {
		return "", fmt.Errorf("bearer token: %s format is wrong", bearerToken)
	}
	return parts[1], nil
}

func GetUserFromReq(req *http.Request) (*v1beta1.UserInfo, error) {
	token, err := GetTokenFromReq(req)
	if err != nil {
		return nil, err
	}

	userInfo, err := jwt.GetAuthJwtImpl().Authentication(token)
	if err != nil {
		return nil, err
	}

	return userInfo, nil
}
