/*
Copyright 2021 KubeCube Authors

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package install

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/kubecube-io/kubecube/pkg/clog"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/kubecube-io/kubecube/pkg/utils/errcode"
	"github.com/kubecube-io/kubecube/pkg/utils/response"
)

// subPath is where these routes sit under the platform's API root.
const subPath = "/install"

// handler serves the bootstrap command's files and the credential it carries.
type handler struct {
	store TokenStore
	now   func() time.Time
	// credentials mints the pivot credential a member registers with. It is a
	// field rather than a direct call so the tests do not need a live apiserver.
	credentials CredentialMinter
}

// NewHandler builds the handler the API server registers.
func NewHandler() *handler {
	return &handler{
		store:       NewConfigMapStore(),
		now:         time.Now,
		credentials: NewServiceAccountMinter(),
	}
}

// AddApisTo registers the human-facing API under the platform's API root.
//
// Two kinds of route, because they authenticate differently and that difference
// is the point of the whole design:
//
//   - the token endpoints are authenticated by the ordinary session, because a
//     person in the console is asking for a command;
//   - the artifact and credential endpoints are NOT, because they are fetched
//     from a shell on a cluster that has not joined yet and has no session. They
//     are authenticated by the token in the query, which is bound to one cluster
//     name, good for one use, and expires.
//
// The public ones are therefore listed in the auth middleware's whitelist; see
// pkg/apiserver/middlewares/auth. Registering them here without that entry would
// answer a `curl | bash` with a 401 that no shell can fix.
// AddPublicApisTo registers the routes a shell fetches, before the ordinary
// authentication middlewares are installed.
//
// They cannot sit behind the session: the cluster calling them has not joined
// yet and has no session, and a `curl | bash` that answers 401 is one no shell
// can fix. What guards them instead is the token in their query — bound to one
// cluster name, good for one use, expiring — so being outside the middleware is
// the design, not an oversight. Registering them after the middlewares would
// silently require a session and make the whole command unusable.
func (h *handler) AddPublicApisTo(root *gin.Engine) {
	r := root.Group(constants.ApiPathRoot + subPath)

	r.GET("bootstrap/:name", h.getArtifact)
	r.GET("pivot-kubeconfig", h.getPivotKubeConfig)
}

// AddApisTo registers the route a person uses, after the middlewares.
//
// Minting a command is a session-authenticated action: it is the one route here
// that changes something, and the account asking for it is the account the
// record names.
func (h *handler) AddApisTo(root *gin.Engine) {
	r := root.Group(constants.ApiPathRoot + subPath)

	r.POST("token", h.mintToken)
}

type mintRequest struct {
	// ClusterName is the ONLY cluster the command may onboard. Requiring it is
	// what stops a command minted while thinking about a test cluster from
	// building a production one.
	ClusterName string `json:"clusterName"`
}

type mintResponse struct {
	// Token is shown once and never stored. The record keeps a digest.
	Token string `json:"token"`

	// ClusterName echoes what the token is bound to.
	ClusterName string `json:"clusterName"`

	// ExpiresAt bounds how long the command is good for.
	ExpiresAt time.Time `json:"expiresAt"`

	// PivotAPI is the address the member's warden reports to.
	PivotAPI string `json:"pivotApi"`

	// ConsoleOrigin is where the operator's browser reached the console. The
	// command's curl uses it, because that is the address the operator has
	// proved reachable from where they are.
	ConsoleOrigin string `json:"consoleOrigin"`

	// Command is the whole thing, so a console does not have to reassemble it
	// and cannot get the quoting wrong.
	Command string `json:"command"`
}

// mintToken answers a command's token and the addresses it needs.
// @Summary Mint an onboarding token
// @Description issue a one-time token for one cluster name and return the command it belongs in
// @Tags install
// @Param mintRequest body mintRequest true "cluster the command will onboard"
// @Success 200 {object} mintResponse
// @Failure 400 {object} errcode.ErrorInfo
// @Router /api/v1/cube/install/token  [post]
func (h *handler) mintToken(c *gin.Context) {
	body := mintRequest{}
	if err := c.ShouldBindJSON(&body); err != nil {
		response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest, err.Error()))
		return
	}

	clusterName := strings.TrimSpace(body.ClusterName)
	if clusterName == "" {
		response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest,
			"clusterName is required: the command is bound to one cluster"))
		return
	}

	// A token that cannot be served is worse than no token: the operator runs the
	// command, the pivot mints and spends it, and the download fails. The bundle
	// is checked before minting so that answer comes here instead.
	if missing := Missing(); len(missing) > 0 {
		response.FailReturn(c, errcode.CustomReturn(http.StatusServiceUnavailable,
			"this pivot cannot serve an onboarding command: the install bundle is missing %v under %v",
			strings.Join(missing, ", "), Dir()))
		return
	}

	issuedBy := c.GetString(constants.UserName)
	if issuedBy == "" {
		response.FailReturn(c, errcode.AuthenticateError)
		return
	}

	token, record, err := Mint(clusterName, issuedBy, DefaultTTL, h.now())
	if err != nil {
		response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest, err.Error()))
		return
	}

	if err := h.store.Save(clusterName, record); err != nil {
		clog.Error("cannot store the onboarding record for cluster %v: %v", clusterName, err)
		response.FailReturn(c, errcode.CustomReturn(http.StatusInternalServerError,
			"cannot store the onboarding record: %v", err))
		return
	}

	origin := consoleOrigin(c)

	response.SuccessReturn(c, mintResponse{
		Token:         token.Secret,
		ClusterName:   clusterName,
		ExpiresAt:     token.ExpiresAt,
		PivotAPI:      pivotAddress(origin),
		ConsoleOrigin: origin,
		Command:       commandFor(origin, token.Secret, clusterName, pivotAddress(origin)),
	})
}

// getArtifact serves one file the bootstrap needs, after redeeming its token.
// @Summary Serve a bootstrap artifact
// @Description serve the bootstrap script, the manifests and the chart a one-command member install downloads
// @Tags install
// @Param name path string true "artifact name"
// @Param token query string true "the one-time onboarding token"
// @Param cluster query string true "the cluster name the command will register"
// @Produce application/octet-stream
// @Success 200 {file} binary
// @Failure 401 {object} errcode.ErrorInfo
// @Failure 404 {object} errcode.ErrorInfo
// @Router /api/v1/cube/install/bootstrap/{name}  [get]
func (h *handler) getArtifact(c *gin.Context) {
	// The artifact is looked up before the token is redeemed, so a bundle that
	// is missing a file does not spend a token on a download that cannot happen.
	artifact, path, err := Find(c.Param("name"))
	if err != nil {
		response.FailReturn(c, errcode.CustomReturn(http.StatusNotFound, err.Error()))
		return
	}

	if _, ok := h.redeem(c); !ok {
		return
	}

	c.Header("Content-Type", artifact.ContentType)
	c.Header("Content-Disposition", fmt.Sprintf(`attachment; filename="%v"`, artifact.Name))
	// A token-bearing URL must not be cached by anything in between: a shared
	// cache would hand the file to the next caller without asking the token.
	c.Header("Cache-Control", "no-store")
	c.File(path)
}

// getPivotKubeConfig answers a credential a member's warden uses to create its
// Cluster object on the pivot, after redeeming the command's token.
//
// It is NOT the pivot's administrator kubeconfig. It is a ServiceAccount token
// bound to the warden's own role, minted for this request and expiring on the
// platform's own schedule, so the worst a leaked command line yields is a
// credential that can do what a member's warden does and nothing else. The
// installer replaces it again with an in-cluster ServiceAccount token before it
// finishes, so this is the intermediate credential that lets a member register
// at all.
// @Summary Serve the pivot credential a member registers with
// @Description serve a kubeconfig a member's warden uses to create its Cluster object on the pivot
// @Tags install
// @Param token query string true "the one-time onboarding token"
// @Param cluster query string true "the cluster name the command will register"
// @Produce text/plain
// @Success 200 {string} string
// @Failure 401 {object} errcode.ErrorInfo
// @Router /api/v1/cube/install/pivot-kubeconfig  [get]
func (h *handler) getPivotKubeConfig(c *gin.Context) {
	record, ok := h.precheckRedeem(c)
	if !ok {
		return
	}

	kubeconfig, err := h.credentials.Mint(record.ClusterName)
	if err != nil {
		response.FailReturn(c, errcode.CustomReturn(http.StatusServiceUnavailable,
			"this pivot cannot mint a registration credential: %v", err))
		return
	}

	// Spending happens after the credential is minted, not before: a mint that
	// failed leaves the token usable, and a token is not worth spending on
	// nothing.
	if err := h.store.MarkUsed(record.ClusterName, h.now()); err != nil {
		clog.Error("cannot mark the onboarding token for cluster %v used: %v", record.ClusterName, err)
		response.FailReturn(c, errcode.CustomReturn(http.StatusInternalServerError, err.Error()))
		return
	}

	c.Header("Content-Type", "text/plain; charset=utf-8")
	c.Header("Cache-Control", "no-store")
	c.String(http.StatusOK, kubeconfig)
}

// redeem answers the record for a token-bearing request, marking it used when it
// may be. It reports whether the caller may proceed.
func (h *handler) redeem(c *gin.Context) (Record, bool) {
	record, ok := h.precheckRedeem(c)
	if !ok {
		return record, false
	}

	// Marking used here rather than after the file is written: two requests that
	// raced this far must not both write a file, and the second has to be
	// refused. A file that fails to write after this leaves the token spent, which
	// is the honest state — the command ran.
	if err := h.store.MarkUsed(record.ClusterName, h.now()); err != nil {
		clog.Error("cannot mark the onboarding token for cluster %v used: %v", record.ClusterName, err)
		response.FailReturn(c, errcode.CustomReturn(http.StatusInternalServerError, err.Error()))
		return record, false
	}

	return record, true
}

// precheckRedeem validates the token without spending it.
func (h *handler) precheckRedeem(c *gin.Context) (Record, bool) {
	secret := c.Query("token")
	clusterName := c.Query("cluster")
	if secret == "" || clusterName == "" {
		response.FailReturn(c, errcode.AuthenticateError)
		return Record{}, false
	}

	record, found, err := h.store.Load(clusterName)
	if err != nil {
		clog.Error("cannot read the onboarding record for cluster %v: %v", clusterName, err)
		response.FailReturn(c, errcode.CustomReturn(http.StatusInternalServerError, err.Error()))
		return Record{}, false
	}
	if !found {
		response.FailReturn(c, errcode.AuthenticateError)
		return Record{}, false
	}

	if err := Redeem(secret, clusterName, record, h.now()); err != nil {
		response.FailReturn(c, errcode.CustomReturn(http.StatusUnauthorized, err.Error()))
		return Record{}, false
	}

	return record, true
}

// consoleOrigin answers the address the operator reached the console at.
//
// It comes from the request rather than from configuration because the command's
// curl has to work from where the operator is standing: a pivot configured with
// an internal name is reachable from inside the platform's network and not from
// a browser on a laptop. The Origin header is the strongest statement available;
// the scheme and host of the request are the fallback.
func consoleOrigin(c *gin.Context) string {
	if origin := c.GetHeader("Origin"); origin != "" {
		return origin
	}
	scheme := c.GetHeader("X-Forwarded-Proto")
	if scheme == "" {
		scheme = "http"
		if c.Request.TLS != nil {
			scheme = "https"
		}
	}
	host := c.GetHeader("X-Forwarded-Host")
	if host == "" {
		host = c.Request.Host
	}
	return scheme + "://" + host
}

// pivotAddress answers `<host>:30443` — the NodePort the chart publishes the
// platform's API on and the address a member's warden dials.
//
// The host is taken from the console's own address so the two agree, and the
// port is the chart's fixed one. It is a single function so that when the chart
// makes that port a value, there is one place to read it from.
func pivotAddress(origin string) string {
	host := origin
	if i := strings.Index(host, "://"); i >= 0 {
		host = host[i+3:]
	}
	if i := strings.IndexAny(host, ":/"); i >= 0 {
		host = host[:i]
	}
	return host + ":30443"
}

// commandFor answers the one line an operator pastes.
//
// It is built here rather than in the console so that the quoting is one
// implementation's problem: a cluster name with a quote in it, an address with a
// port, and a token with URL-safe characters all have to survive one round trip.
func commandFor(origin, token, clusterName, pivotAPI string) string {
	scriptURL := fmt.Sprintf("%v%v/bootstrap/member-bootstrap.sh?token=%v&cluster=%v",
		origin, constants.ApiPathRoot+subPath, token, clusterName)
	return fmt.Sprintf("curl -fsSL %q | bash -s -- --pivot %q --cluster %q --token %q",
		scriptURL, pivotAPI, clusterName, token)
}
