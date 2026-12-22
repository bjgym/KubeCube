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

package key

import (
	"context"
	"strings"

	"github.com/gin-gonic/gin"
	uuid "github.com/google/uuid"
	"k8s.io/api/authentication/v1beta1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	key "github.com/kubecube-io/kubecube/pkg/apis/user/v1"
	"github.com/kubecube-io/kubecube/pkg/authentication/authenticators/jwt"
	"github.com/kubecube-io/kubecube/pkg/authentication/authenticators/token"
	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/clog"
	"github.com/kubecube-io/kubecube/pkg/utils/audit"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/kubecube-io/kubecube/pkg/utils/errcode"
	"github.com/kubecube-io/kubecube/pkg/utils/response"
)

const (
	UserLabel = "kubecube.io/user"
)

// CreateKey creates ak and sk
// create ak & sk
// @Summary create key
// @Description create ak & sk keys
// @Tags key
// @Success 200 {object} map[string]string "{"accessKey":"xxx","secretKey":"xxx"}"
// @Failure 500 {object} errcode.ErrorInfo
// @Router /api/v1/cube/key/create  [get]
func CreateKey(c *gin.Context) {
	// get user info
	userInfo, err := token.GetUserFromReq(c.Request)
	if err != nil {
		response.FailReturn(c, errcode.AuthenticateError)
		return
	}
	c = audit.SetAuditInfo(c, audit.CreateKey, userInfo.Username, userInfo)

	// max key num <= 5
	localClient := clients.Interface().Kubernetes(constants.LocalCluster)
	ctx := context.Background()
	keyList := key.KeyList{}
	err = localClient.Cache().List(ctx, &keyList, client.MatchingLabels{UserLabel: userInfo.Username})
	if err != nil {
		response.FailReturn(c, errcode.BadRequest(err))
		return
	}
	if len(keyList.Items) >= 5 {
		response.FailReturn(c, errcode.MaxKeyErr)
		return
	}

	// create ak & sk
	accessKey := GetUUID()
	secretKey := GetUUID()

	// create key
	keyInfo := key.Key{
		TypeMeta: metav1.TypeMeta{
			Kind:       "key",
			APIVersion: "user.kubecube.io/v1",
		},
		ObjectMeta: metav1.ObjectMeta{
			Name: accessKey,
			Labels: map[string]string{
				UserLabel: userInfo.Username,
			},
		},
		Spec: key.KeySpec{
			SecretKey: secretKey,
			User:      userInfo.Username,
		},
	}
	err = localClient.Direct().Create(ctx, &keyInfo)
	if err != nil {
		response.FailReturn(c, errcode.BadRequest(err))
		return
	}

	// return
	result := map[string]string{
		"accessKey": accessKey,
		"secretKey": secretKey,
	}
	response.SuccessReturn(c, result)
}

// DeleteKey delete ak and sk
// @Summary delete key
// @Description delete ak & sk keys
// @Tags key
// @Param	accessKey		query	string	true	"access key"
// @Success 200 {object} response.SuccessInfo
// @Failure 500 {object} errcode.ErrorInfo
// @Router /api/v1/cube/key  [delete]
func DeleteKey(c *gin.Context) {
	accessKey := c.Query("accessKey")
	// get user info
	userInfo, err := token.GetUserFromReq(c.Request)
	if err != nil {
		response.FailReturn(c, errcode.AuthenticateError)
		return
	}
	// get key
	localClient := clients.Interface().Kubernetes(constants.LocalCluster)
	ctx := context.Background()
	keyInfo := key.Key{}
	err = localClient.Cache().Get(ctx, types.NamespacedName{Name: accessKey}, &keyInfo)
	if err != nil {
		if errors.IsNotFound(err) {
			response.FailReturn(c, errcode.KeyNotExistErr)
			return
		}
		response.FailReturn(c, errcode.BadRequest(err))
		return
	}
	if userInfo.Username != keyInfo.Spec.User {
		response.FailReturn(c, errcode.NotMatchErr)
		return
	}
	err = localClient.Direct().Delete(ctx, &keyInfo)
	if err != nil {
		response.FailReturn(c, errcode.BadRequest(err))
		return
	}

	c = audit.SetAuditInfo(c, audit.DeleteKey, accessKey, keyInfo)

	response.SuccessReturn(c, nil)
}

// ListKey query key by token
// @Summary list key
// @Description query key by token
// @Tags key
// @Success 200 {object} v1.KeyList
// @Failure 500 {object} errcode.ErrorInfo
// @Router /api/v1/cube/key  [get]
func ListKey(c *gin.Context) {
	// get user info
	userInfo, err := token.GetUserFromReq(c.Request)
	if err != nil {
		response.FailReturn(c, errcode.AuthenticateError)
		return
	}
	// get key
	localClient := clients.Interface().Kubernetes(constants.LocalCluster).Cache()
	ctx := context.Background()
	keyList := key.KeyList{}
	err = localClient.List(ctx, &keyList, client.MatchingLabels{UserLabel: userInfo.Username})
	if err != nil {
		response.FailReturn(c, errcode.BadRequest(err))
		return
	}
	response.SuccessReturn(c, keyList)
}

// GetTokenByKey get token by key
// @Summary get token by key
// @Description query key by ak&sk
// @Tags key
// @Param	accessKey	query	string	false "access key"
// @Param	secretKey		query	string	false	"secret key"
// @Success 200 {object} map[string]string "{"token":""}"
// @Failure 500 {object} errcode.ErrorInfo
// @Router /api/v1/cube/key/token  [get]
func GetTokenByKey(c *gin.Context) {
	accessKey := c.Query("accessKey")
	secretKey := c.Query("secretKey")

	// get key
	localClient := clients.Interface().Kubernetes(constants.LocalCluster).Direct()
	ctx := context.Background()
	keyInfo := key.Key{}
	err := localClient.Get(ctx, types.NamespacedName{Name: accessKey}, &keyInfo)
	if err != nil {
		if errors.IsNotFound(err) {
			response.FailReturn(c, errcode.KeyNotExistErr)
			return
		}
		response.FailReturn(c, errcode.BadRequest(err))
		return
	}
	if secretKey != keyInfo.Spec.SecretKey {
		response.FailReturn(c, errcode.SecretNotMatchErr)
		return
	}

	// is user exist
	user := key.User{}
	err = localClient.Get(ctx, types.NamespacedName{Name: keyInfo.Spec.User}, &user)
	if err != nil {
		if errors.IsNotFound(err) {
			response.FailReturn(c, errcode.UserNotExistErr)
			return
		}
		clog.Info("check user exist, fail %v", err)
		response.FailReturn(c, errcode.BadRequest(err))
		return
	}

	// gen token
	authJwtImpl := jwt.GetAuthJwtImpl()
	token, errInfo := authJwtImpl.GenerateToken(&v1beta1.UserInfo{Username: user.Name})
	if errInfo != nil {
		clog.Info("gen token fail, %v", errInfo)
		response.FailReturn(c, errcode.BadRequest(err))
		return
	}
	result := map[string]string{
		"token": token,
	}
	response.SuccessReturn(c, result)
}

func GetUUID() string {
	s := uuid.NewString()
	return strings.ReplaceAll(s, "-", "")
}
