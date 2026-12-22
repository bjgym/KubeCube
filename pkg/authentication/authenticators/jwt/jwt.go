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

package jwt

import (
	"fmt"
	"time"

	"github.com/golang-jwt/jwt"
	"k8s.io/api/authentication/v1beta1"

	"github.com/kubecube-io/kubecube/pkg/authentication"
	"github.com/kubecube-io/kubecube/pkg/clog"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/kubecube-io/kubecube/pkg/utils/env"
)

const BearerTokenPrefix = "Bearer"

var (
	Config      authentication.JwtConfig
	authJwtImpl AuthJwt
)

type AuthJwt struct {
	JwtSecret           string
	TokenExpireDuration int64
	JwtIssuer           string
}

type Claims struct {
	UserInfo v1beta1.UserInfo
	jwt.StandardClaims
}

func GetAuthJwtImpl() *AuthJwt {
	if authJwtImpl.JwtSecret != "" {
		return &authJwtImpl
	}
	return &AuthJwt{
		JwtSecret:           env.JwtSecret(),
		TokenExpireDuration: Config.TokenExpireDuration,
		JwtIssuer:           Config.JwtIssuer,
	}
}

func (a *AuthJwt) GenerateToken(user *v1beta1.UserInfo) (string, error) {
	return a.GenerateTokenWithExpired(user, constants.DefaultTokenExpireDuration)
}

func (a *AuthJwt) GenerateTokenWithExpired(user *v1beta1.UserInfo, expireDuration int64) (string, error) {
	var tokenExpireDuration int64 = constants.DefaultTokenExpireDuration
	if a.TokenExpireDuration > 0 {
		tokenExpireDuration = a.TokenExpireDuration
	}
	if expireDuration > 0 {
		tokenExpireDuration = expireDuration
	}

	claims := Claims{
		UserInfo: v1beta1.UserInfo{
			Username: user.Username,
			Groups:   []string{constants.KubeCube},
		},
		StandardClaims: jwt.StandardClaims{
			ExpiresAt: time.Now().Unix() + tokenExpireDuration,
			Issuer:    a.JwtIssuer,
		},
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signedToken, signErr := token.SignedString([]byte(a.JwtSecret))
	if signErr != nil {
		return "", fmt.Errorf("sign token with jwt secret error: %s", signErr)
	}
	clog.Debug("generate token success, new token is %v, secret is %v, issuer is %v", signedToken, a.JwtSecret, a.JwtIssuer)
	return signedToken, nil
}

func (a *AuthJwt) Authentication(token string) (user *v1beta1.UserInfo, err error) {
	claims := &Claims{}

	// Empty bearer tokens aren't valid
	if len(token) == 0 {
		return nil, fmt.Errorf("invaild token")
	}

	newToken, parseErr := jwt.ParseWithClaims(token, claims, func(token *jwt.Token) (interface{}, error) {
		return []byte(a.JwtSecret), nil
	})
	if parseErr != nil {
		return nil, fmt.Errorf("parse token error, jwt secret: %v, token: %v, error: %v", a.JwtSecret, token, parseErr)
	}
	if claims, ok := newToken.Claims.(*Claims); ok && newToken.Valid {
		return &claims.UserInfo, nil
	}
	return nil, fmt.Errorf("invaild token")
}

func (a *AuthJwt) RefreshToken(token string) (*v1beta1.UserInfo, string, error) {
	userInfo, err := a.Authentication(token)
	if err != nil {
		return nil, "", err
	}

	newToken, err := a.GenerateToken(userInfo)
	if err != nil {
		return nil, "", err
	}

	return userInfo, newToken, nil
}
