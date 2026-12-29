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

package user_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"

	"github.com/gin-gonic/gin"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	"k8s.io/api/authentication/v1beta1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/apis"
	userv1 "github.com/kubecube-io/kubecube/pkg/apis/user/v1"
	"github.com/kubecube-io/kubecube/pkg/apiserver/cubeapi/user"
	"github.com/kubecube-io/kubecube/pkg/apiserver/middlewares/auth"
	"github.com/kubecube-io/kubecube/pkg/authentication/authenticators/jwt"
	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/multicluster"
	"github.com/kubecube-io/kubecube/pkg/multicluster/client/fake"
	"github.com/kubecube-io/kubecube/pkg/utils/audit"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

type header struct {
	Key   string
	Value string
}

func performRequest(r http.Handler, method, path string, body []byte, headers ...header) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, nil)
	if body != nil {
		req.Body = io.NopCloser(bytes.NewBuffer(body))
	}
	for _, h := range headers {
		req.Header.Add(h.Key, h.Value)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

var _ = Describe("User", func() {

	var admin *userv1.User
	var platformAdmin *rbacv1.ClusterRole
	var platformAdminRoleBinding *rbacv1.ClusterRoleBinding

	BeforeEach(func() {
		admin = &userv1.User{
			TypeMeta: metav1.TypeMeta{
				APIVersion: "apiextensions.k8s.io/v1",
				Kind:       "User",
			},
			ObjectMeta: metav1.ObjectMeta{
				Name: "admin",
			},
			Spec: userv1.UserSpec{
				Password: "admin",
			},
		}
		platformAdmin = &rbacv1.ClusterRole{
			TypeMeta: metav1.TypeMeta{
				APIVersion: "rbac.authorization.k8s.io/v1",
				Kind:       "ClusterRole",
			},
			ObjectMeta: metav1.ObjectMeta{
				Name: "platform-admin",
			},
			Rules: []rbacv1.PolicyRule{{
				APIGroups: []string{"*"},
				Resources: []string{"*"},
				Verbs:     []string{"*"},
			}},
		}
		platformAdminRoleBinding = &rbacv1.ClusterRoleBinding{
			TypeMeta: metav1.TypeMeta{
				APIVersion: "rbac.authorization.k8s.io/v1",
				Kind:       "ClusterRoleBinding",
			},
			ObjectMeta: metav1.ObjectMeta{
				Name: "admin-in-cluster",
			},
			RoleRef: rbacv1.RoleRef{
				APIGroup: "rbac.authorization.k8s.io",
				Kind:     "ClusterRole",
				Name:     "platform-admin",
			},
			Subjects: []rbacv1.Subject{{
				APIGroup: "rbac.authorization.k8s.io",
				Kind:     "User",
				Name:     "admin",
			}},
		}
	})

	JustBeforeEach(func() {
		scheme := runtime.NewScheme()
		apis.AddToScheme(scheme)
		corev1.AddToScheme(scheme)
		appsv1.AddToScheme(scheme)
		coordinationv1.AddToScheme(scheme)
		rbacv1.AddToScheme(scheme)
		opts := &fake.Options{
			Scheme:               scheme,
			Objs:                 []client.Object{},
			ClientSetRuntimeObjs: []runtime.Object{},
			Lists: []client.ObjectList{
				&userv1.UserList{Items: []userv1.User{*admin}},
				&rbacv1.ClusterRoleList{Items: []rbacv1.ClusterRole{*platformAdmin}},
				&rbacv1.ClusterRoleBindingList{Items: []rbacv1.ClusterRoleBinding{*platformAdminRoleBinding}},
			},
		}

		multicluster.InitFakeMultiClusterMgrWithOpts(opts)
		clients.InitCubeClientSetWithOpts(nil)
	})

	It("create user", func() {
		userItem := userv1.User{
			ObjectMeta: metav1.ObjectMeta{
				Name: "test123",
			},
			Spec: userv1.UserSpec{
				Password: "test1234",
			},
		}
		userBody, _ := json.Marshal(userItem)

		// create user by api
		router := gin.New()
		router.POST("/api/v1/cube/user", user.CreateUser, func(c *gin.Context) {
			body := c.GetString(audit.EventRequestBody)
			Expect(body).To(ContainSubstring(userItem.Name))
			Expect(body).NotTo(ContainSubstring(`"password"`))
		})
		w := performRequest(router, http.MethodPost, "/api/v1/cube/user", userBody)
		Expect(w.Code).To(Equal(http.StatusOK))

		// get user and check
		cli := clients.Interface().Kubernetes(constants.LocalCluster).Direct()
		user := &userv1.User{}
		err := cli.Get(context.Background(), client.ObjectKey{Name: "test123"}, user)
		Expect(err).To(BeNil())
		Expect(user.Spec.Password).To(Equal("8df43795a53c3761fe6e7cfbda1ff701"))
	})

	It("list user", func() {
		router := gin.New()
		router.Use(auth.Auth())
		router.GET("/api/v1/cube/user", user.ListUsers)
		authJwtImpl := jwt.GetAuthJwtImpl()
		token, err := authJwtImpl.GenerateToken(&v1beta1.UserInfo{Username: "admin"})
		Expect(err).To(BeNil())
		b := jwt.BearerTokenPrefix + " " + token
		auth := header{Key: constants.AuthorizationHeader, Value: b}
		w := performRequest(router, http.MethodGet, "/api/v1/cube/user", []byte(""), auth)
		userList := &userv1.UserList{}
		_ = json.Unmarshal(w.Body.Bytes(), userList)
		Expect(w.Code).To(Equal(http.StatusOK))
	})

	It("update user", func() {
		userItem := userv1.User{
			Spec: userv1.UserSpec{
				Password: "abc123456",
			},
		}
		userBody, _ := json.Marshal(userItem)

		// update user by api
		router := gin.New()
		router.PUT("/api/v1/cube/user/:username", user.UpdateUser)
		w := performRequest(router, http.MethodPut, "/api/v1/cube/user/admin", userBody)
		Expect(w.Code).To(Equal(http.StatusOK))

		// get user and check
		cli := clients.Interface().Kubernetes(constants.LocalCluster).Direct()
		user := &userv1.User{}
		err := cli.Get(context.Background(), client.ObjectKey{Name: "admin"}, user)
		Expect(err).To(BeNil())
		Expect(user.Spec.Password).To(Equal("243440cb7dfa88995ba512e4b4d31bcc"))
	})

})
