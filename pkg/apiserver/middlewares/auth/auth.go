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

package auth

import (
	"net/http"
	"net/url"
	"regexp"

	"github.com/gin-gonic/gin"
	"k8s.io/api/authentication/v1beta1"

	"github.com/kubecube-io/kubecube/pkg/authentication/authenticators/jwt"
	"github.com/kubecube-io/kubecube/pkg/authentication/authenticators/token"
	"github.com/kubecube-io/kubecube/pkg/authentication/identityprovider/generic"
	"github.com/kubecube-io/kubecube/pkg/clog"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/kubecube-io/kubecube/pkg/utils/errcode"
	"github.com/kubecube-io/kubecube/pkg/utils/response"
)

var AuthWhiteList = map[string]string{
	constants.ApiPathRoot + "/login":                http.MethodPost,
	constants.ApiPathRoot + "/audit":                http.MethodPost,
	constants.ApiPathRoot + "/key/token":            http.MethodGet,
	constants.ApiPathRoot + "/authorization/access": http.MethodPost,
	constants.ApiPathRoot + "/oauth/redirect":       http.MethodGet,
	constants.ApiPathRoot + "/user/pwd":             http.MethodPut,
	constants.ApiPathRoot + "/user/valid/:username": http.MethodGet,
	constants.ApiPathRoot + "/clusters/register":    http.MethodPost,
}

func WithinWhiteList(url *url.URL, method string, whiteList map[string]string) bool {
	queryUrl := url.Path
	for k, v := range whiteList {
		match, err := regexp.MatchString(k, queryUrl)
		if err == nil && match && method == v {
			return true
		}
	}
	return false
}

func Auth() gin.HandlerFunc {
	return func(c *gin.Context) {
		if WithinWhiteList(c.Request.URL, c.Request.Method, AuthWhiteList) {
			return
		}

		authJwtImpl := jwt.GetAuthJwtImpl()

		if generic.Config.GenericAuthIsEnable {
			genericAuth(c, authJwtImpl)
		} else {
			defaultAuth(c, authJwtImpl)
		}
		c.Next()
	}
}

func defaultAuth(c *gin.Context, authJwtImpl *jwt.AuthJwt) {
	userToken, err := token.GetTokenFromReq(c.Request)
	if err != nil {
		clog.Warn("request api %v auth failed: %v", c.Request.URL, err)
		response.FailReturn(c, errcode.AuthenticateError)
		return
	}

	user, newToken, err := authJwtImpl.RefreshToken(userToken)
	if err != nil {
		clog.Warn(err.Error())
		response.FailReturn(c, errcode.AuthenticateError)
		return
	}

	v := jwt.BearerTokenPrefix + " " + newToken

	c.Request.Header.Set(constants.AuthorizationHeader, v)
	c.Request.Header.Set(constants.ImpersonateUserKey, user.Username)
	c.SetCookie(constants.AuthorizationHeader, v, int(authJwtImpl.TokenExpireDuration), "/", "", false, true)
	c.Set(constants.UserName, user.Username)
}

func genericAuth(c *gin.Context, authJwtImpl *jwt.AuthJwt) {
	h := generic.GetProvider()
	user, err := h.Authenticate(c.Request.Header)
	if err != nil {
		clog.Warn("generic auth error: %v", err)
		response.FailReturn(c, errcode.AuthenticateError)
		return
	}
	newToken, err := authJwtImpl.GenerateToken(&v1beta1.UserInfo{Username: user.GetUserName()})
	if err != nil {
		clog.Warn(err.Error())
		response.FailReturn(c, errcode.AuthenticateError)
		return
	}
	b := jwt.BearerTokenPrefix + " " + newToken
	c.Request.Header.Set(constants.AuthorizationHeader, b)
	c.SetCookie(constants.AuthorizationHeader, b, int(authJwtImpl.TokenExpireDuration), "/", "", false, true)
	c.Request.Header.Set(constants.ImpersonateUserKey, user.GetUserName())
	for k, v := range user.GetRespHeader() {
		if k == "Cookie" {
			if len(v) > 1 {
				c.Header(k, v[0])
			}
			break
		}
	}
	c.Set(constants.UserName, user.GetUserName())
	c.Set(constants.EventAccountId, user.GetAccountId())
}
