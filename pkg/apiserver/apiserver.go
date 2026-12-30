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

package apiserver

import (
	"context"
	"fmt"
	"net/http"
	"time"

	_ "github.com/kubecube-io/kubecube/docs"
	"github.com/kubecube-io/kubecube/pkg/agentapi"
	_ "github.com/kubecube-io/kubecube/pkg/apis/user/v1"
	cubeagent "github.com/kubecube-io/kubecube/pkg/apiserver/cubeapi/agent"
	"github.com/kubecube-io/kubecube/pkg/apiserver/cubeapi/alerttest"
	"github.com/kubecube-io/kubecube/pkg/apiserver/cubeapi/authorization"
	"github.com/kubecube-io/kubecube/pkg/apiserver/cubeapi/cluster"
	"github.com/kubecube-io/kubecube/pkg/apiserver/cubeapi/healthz"
	"github.com/kubecube-io/kubecube/pkg/apiserver/cubeapi/helm"
	cubeinstall "github.com/kubecube-io/kubecube/pkg/apiserver/cubeapi/install"
	"github.com/kubecube-io/kubecube/pkg/apiserver/cubeapi/k8s"
	"github.com/kubecube-io/kubecube/pkg/apiserver/cubeapi/key"
	"github.com/kubecube-io/kubecube/pkg/apiserver/cubeapi/platformmcp"
	resourcemanage "github.com/kubecube-io/kubecube/pkg/apiserver/cubeapi/resourcemanage/handle"
	"github.com/kubecube-io/kubecube/pkg/apiserver/cubeapi/scout"
	"github.com/kubecube-io/kubecube/pkg/apiserver/cubeapi/user"
	"github.com/kubecube-io/kubecube/pkg/apiserver/cubeapi/yamldeploy"
	"github.com/kubecube-io/kubecube/pkg/apiserver/middlewares"
	agentmw "github.com/kubecube-io/kubecube/pkg/apiserver/middlewares/agent"
	auditmw "github.com/kubecube-io/kubecube/pkg/apiserver/middlewares/audit"
	"github.com/kubecube-io/kubecube/pkg/apiserver/middlewares/precheck"
	"github.com/kubecube-io/kubecube/pkg/apiserver/middlewares/recovery"
	"github.com/kubecube-io/kubecube/pkg/clog"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	_ "github.com/kubecube-io/kubecube/pkg/utils/errcode"

	"github.com/gin-gonic/gin"
	swaggerFiles "github.com/swaggo/files"
	ginSwagger "github.com/swaggo/gin-swagger"
	_ "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// APIServer aggregates all cube apis
type APIServer struct {
	*Config

	Server       *http.Server
	SimpleServer *http.Server
}

// @title Swagger KubeCube API
// @version 1.0
// @description This is KubeCube api documentation.
// registerCubeAPI register apis for cube api server
func registerCubeAPI(cfg *Config) http.Handler {
	router := gin.New()

	// register apis do not need middlewares
	auditHandler := auditmw.NewHandler(cfg.Gi18nManagers)
	platformMCP := platformmcp.NewHandler()
	apisOutsideMiddlewares(router, &auditHandler, platformMCP)

	// The onboarding bootstrap routes fetch the files one command needs: the
	// script, the manifests, the chart and the registration credential. They are
	// registered here, before the middlewares, because the cluster calling them
	// has not joined yet and has no session — the token in their query is what
	// guards them. See pkg/apiserver/cubeapi/install.
	cubeinstall.NewHandler().AddPublicApisTo(router)

	// set middlewares for apis below
	middlewares.SetUpMiddlewares(router, cfg.Gi18nManagers)

	// agent human apis: groups, sessions, permissions, requests and change
	// requests. They are registered here, after the middlewares, because they are
	// the console's calls and carry a person's token.
	cubeagent.NewHandler().AddApisTo(router)
	helm.Register(router)
	alerttest.Register(router)

	// Platform MCP personal-centre APIs: the external authorizations a person
	// can list, create and revoke. The MCP endpoint itself is mounted outside
	// the console middlewares in apisOutsideMiddlewares because it also accepts
	// a grant token the console's authenticator does not speak.
	platformMCP.AddApisTo(router)

	// clusters apis handler
	cluster.NewHandler().AddApisTo(router)

	// onboarding command minting: the session-authenticated half of the install
	// API, registered with the console's calls because a person in the console is
	// who asks for a command.
	cubeinstall.NewHandler().AddApisTo(router)

	// authZ apis handler
	authorization.NewHandler().AddApisTo(router)

	registerAccountRoutes(router)

	k8sApiProxy := router.Group(constants.ApiPathRoot + "/proxy")
	{
		proxyHandler := resourcemanage.NewProxyHandler(cfg.EnableVersionConversion)
		k8sApiProxy.Any("/clusters/:cluster/*url", proxyHandler.ProxyHandle)
	}

	// The resource catalogue: the table the front end reads instead of
	// carrying version facts. Conversion-aware, like the proxy it
	// complements.
	resourcemanage.AddCatalogApisTo(router, cfg.EnableVersionConversion)

	k8sApiExtend := router.Group(constants.ApiPathRoot + "/extend")
	{
		extendHandler := resourcemanage.NewExtendHandler(cfg.NginxNamespace, cfg.NginxTcpServiceConfigMap, cfg.NginxUdpServiceConfigMap)
		yamlDeployHandler := yamldeploy.NewHandler(cfg.Gi18nManagers)

		k8sApiExtend.GET("/feature-config", resourcemanage.GetFeatureConfig)
		k8sApiExtend.Any("/clusters/:cluster/resources/:resourceType", extendHandler.ExtendHandle)
		k8sApiExtend.Any("/clusters/:cluster/namespaces/:namespace/:resourceType/:resourceName", extendHandler.ExtendHandle)
		k8sApiExtend.Any("/clusters/:cluster/namespaces/:namespace/:resourceType", extendHandler.ExtendHandle)
		k8sApiExtend.GET("/clusters/:cluster/namespaces/:namespace/logs/:resourceName", resourcemanage.GetPodContainerLog)
		k8sApiExtend.GET("/clusters/:cluster/namespaces/:namespace/proxy/logs/:resourceName", resourcemanage.GetProxyPodContainerLog)
		k8sApiExtend.POST("/clusters/:cluster/yaml/deploy", yamlDeployHandler.Deploy)
		k8sApiExtend.GET("/ingressDomainSuffix", resourcemanage.IngressDomainSuffix)
	}

	return router
}

func NewAPIServerWithOpts(opts *Config) *APIServer {
	router := registerCubeAPI(opts)

	s := &APIServer{
		Server: &http.Server{
			Handler: router,
			Addr:    fmt.Sprintf("%s:%d", opts.BindAddr, opts.InsecurePort),
		},
		Config: opts,
	}

	if opts.SecurePort != 0 {
		s.Server.Addr = fmt.Sprintf("%s:%d", s.Config.BindAddr, s.Config.SecurePort)
	}

	return withSimpleServer(s)
}

func withSimpleServer(s *APIServer) *APIServer {
	router := gin.New()
	router.Use(gin.Recovery())

	if s.SwagEnable {
		// The url pointing to API definition
		url := ginSwagger.URL("/swagger/doc.json")
		router.GET("/swagger/*any", ginSwagger.WrapHandler(swaggerFiles.Handler, url))
	}

	router.GET("/healthz", healthz.HealthyCheck)
	router.GET("/log/level", gin.WrapH(http.HandlerFunc(clog.GetAtomicLevel().ServeHTTP)))
	router.PUT("/log/level", gin.WrapH(http.HandlerFunc(clog.GetAtomicLevel().ServeHTTP)))

	s.SimpleServer = &http.Server{
		Addr:    fmt.Sprintf("%s:%d", s.Config.BindAddr, s.Config.GenericPort),
		Handler: router,
	}

	return s
}

func apisOutsideMiddlewares(root *gin.Engine, auditHandler *auditmw.Handler, platformMCP *platformmcp.Handler) {
	// Platform MCP is user-scoped: a console token is an assistant and a
	// revocable platform grant is an external client. It is registered before
	// the console middlewares because the console's auth would refuse a grant
	// token and would accept a resource session token as a nameless user.
	platformMCP.AddPlatformMCPTo(root, auditHandler)

	// The agent surface answers with its own credential: a session token rather
	// than a person's, verified against the agent signing key. It is registered
	// before the middlewares because the console's auth would otherwise read that
	// token and refuse every request. The walk handed to AgentAuth is where a
	// baseline's full membership is read from — the same enumeration the
	// surface's own list answers — and it is wired here because this is the one
	// function that sees both packages without importing one from the other.
	agentGroup := root.Group(agentapi.Prefix, precheck.PreCheck(), agentmw.AgentAuth(cubeagent.GroupObjects, cubeagent.GroupOfSession), agentmw.Audit(auditHandler), recovery.Recovery())
	cubeagent.AddAgentApisTo(agentGroup)

	scout.AddApisTo(root)

	root.GET(constants.ApiPathRoot+"/extend/configmap/:configmap", resourcemanage.GetConfigMap)
	root.Any(constants.ApiK8sProxyPath+"/*path", k8s.NewHandler().LocalClusterProxy)
}

func (s *APIServer) Initialize() error {
	return nil
}

func (s *APIServer) Run(stop <-chan struct{}) {
	go platformmcp.CleanExpiredHandoffs(stop)
	go func() {
		var err error

		if s.Config.SecurePort != 0 {
			err = s.Server.ListenAndServeTLS(s.Config.TlsCert, s.Config.TlsKey)
		} else {
			err = s.Server.ListenAndServe()
		}

		if err != nil {
			clog.Fatal("cube apiserver start err: %v", err)
		}
	}()

	go func() {
		err := s.SimpleServer.ListenAndServe()
		if err != nil {
			clog.Fatal("cube simple server start err: %v", err)
		}
	}()

	clog.Info("cube apiserver listen in %s", s.Server.Addr)
	clog.Info("cube simple server listen in %v", s.SimpleServer.Addr)

	<-stop

	clog.Info("shutting down cube apiserver and simple server")

	// The context is used to inform the server it has 5 seconds to finish
	// the request it is currently handling
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := s.Server.Shutdown(ctx); err != nil {
		clog.Fatal("cube apiserver forced to shutdown: %v", err)
	}

	if err := s.SimpleServer.Shutdown(ctx); err != nil {
		clog.Fatal("cube simple server forced to shutdown: %v", err)
	}

	clog.Info("cube apiserver and simple server exiting")
}

func registerAccountRoutes(router *gin.Engine) {
	router.POST(constants.ApiPathRoot+"/login", user.Login)
	router.GET(constants.ApiPathRoot+"/oauth/redirect", user.OauthLogin)

	userManage := router.Group(constants.ApiPathRoot + "/user")
	{
		userManage.POST("/", user.CreateUser)
		userManage.PUT("/:username", user.UpdateUser)
		userManage.GET("", user.ListUsers)
		userManage.GET("/template", user.DownloadTemplate)
		userManage.POST("/users", user.BatchCreateUser)
		userManage.GET("/kubeconfigs", user.GetKubeConfig)
		userManage.GET("/members", user.GetMembersByNS)
		userManage.GET("/valid/:username", user.CheckUserValid)
		userManage.PUT("/pwd", user.UpdatePwd)
	}

	keyManage := router.Group(constants.ApiPathRoot + "/key")
	{
		keyManage.GET("/token", key.GetTokenByKey)
		keyManage.POST("/create", key.CreateKey)
		keyManage.DELETE("", key.DeleteKey)
		keyManage.GET("", key.ListKey)
	}
}
