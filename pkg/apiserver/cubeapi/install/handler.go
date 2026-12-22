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

package install

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/kubecube-io/kubecube/pkg/clog"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/kubecube-io/kubecube/pkg/utils/env"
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

	// PivotAPI is the address the member's warden REPORTS to: cube's own HTTPS
	// port, `<nodeIP>:30443`. Its heartbeats go there.
	PivotAPI string `json:"pivotApi"`

	// PivotAPIServer is the address the member's warden REGISTERS against: the
	// pivot's Kubernetes API server, `<nodeIP>:6443`. They are different servers
	// with different credentials, and a command that named only one of them
	// either registered and never reported, or reported and never registered.
	PivotAPIServer string `json:"pivotApiServer"`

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

	origin := strings.TrimRight(consoleOrigin(c), "/")

	// The address is decided here, with the operator's own console in hand, and
	// written down: the credential endpoint is called later by a shell on another
	// cluster and cannot re-derive it. A pivot that cannot name its own address
	// refuses here, before the operator copies a command that cannot work.
	pivotAPI := pivotAddress(origin)
	if pivotAPI == "" {
		response.FailReturn(c, errcode.CustomReturn(http.StatusServiceUnavailable,
			"this pivot does not know its own external address: set global.nodeIP in the chart, or reach the console at the address members should dial"))
		return
	}
	record.PivotAPI = pivotAPI
	apiServer := pivotAPIServerAddress(origin)
	if apiServer == "" {
		response.FailReturn(c, errcode.CustomReturn(http.StatusServiceUnavailable,
			"this pivot cannot name its own Kubernetes API server, so a member has nowhere to register; check the pivot's Cluster object records spec.kubernetesAPIEndpoint"))
		return
	}
	record.PivotAPIServer = apiServer
	if err := h.store.Save(clusterName, record); err != nil {
		clog.Error("cannot store the onboarding record for cluster %v: %v", clusterName, err)
		response.FailReturn(c, errcode.CustomReturn(http.StatusInternalServerError,
			"cannot store the onboarding record: %v", err))
		return
	}

	response.SuccessReturn(c, mintResponse{
		Token:          token.Secret,
		ClusterName:    clusterName,
		ExpiresAt:      token.ExpiresAt,
		PivotAPI:       pivotAPI,
		PivotAPIServer: apiServer,
		ConsoleOrigin:  origin,
		Command:        commandFor(origin, token.Secret, clusterName, pivotAPI, apiServer, env.ImageRegistry(), env.ImageProject(), env.ImageTag()),
	})
}

// getArtifact serves one file the bootstrap needs, after checking its token.
//
// It CHECKS the token and does not spend it. One command downloads three files
// and then the credential, and the credential is what spends the token: a token
// spent here would refuse the second download and leave the operator holding a
// command that cannot run. The files are the installer's own scripts and chart —
// not secrets — so re-serving them to a live token costs nothing, while refusing
// the second one would cost the whole feature.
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
	// The artifact is looked up before the token is checked, so a bundle that is
	// missing a file answers with what is missing rather than with a refusal,
	// which is the answer an operator can act on.
	artifact, path, err := Find(c.Param("name"))
	if err != nil {
		response.FailReturn(c, errcode.CustomReturn(http.StatusNotFound, err.Error()))
		return
	}

	if _, ok := h.precheckRedeem(c); !ok {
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

	// The address comes from the record, which was written while the console was
	// in hand. Re-deriving it here would answer with whatever this request
	// happens to carry — and this request is a shell on another cluster, with no
	// origin at all.
	kubeconfig, err := h.credentials.Mint(record.ClusterName, record.PivotAPIServer)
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

// precheckRedeem validates the token without spending it.
//
// Spending is the credential endpoint's job alone: it is the one response that
// hands out access, so it is the one that ends the command's life. Every other
// request on this path is a file download that has to work more than once.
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

// pivotAddress answers the address the command tells the operator to dial.
//
// It delegates to PivotAddress, which the registration credential also uses:
// the command and the credential it downloads have to name the same pivot, and
// they did not once — the command used the browser's host, the credential used
// the chart's `PIVOT_CUBE_HOST`, and an unconfigured pivot published a command
// carrying a credential for `x.x.x.x`.

// commandFor answers the one line an operator pastes.
//
// It is built here rather than in the console so that the quoting is one
// implementation's problem: a cluster name with a quote in it, an address with a
// port, and a token with URL-safe characters all have to survive one round trip.
//
// Two details the first version got wrong on a live pivot:
//
//   - the initial fetch was plain `curl -fsSL`, so a pivot serving its
//     self-signed certificate from `certs.mode: auto` refused the script before
//     any of the script's own TLS fallback could run. `-k` makes the fetch work
//     against that certificate and against plain HTTP alike; the credential the
//     script later fetches still carries the API server CA and is verified.
//   - the pipeline's exit status was bash's, so a curl that failed answered 0 and
//     looked like a successful install. `set -o pipefail` inside a subshell keeps
//     the shell's own options untouched while making a failed fetch fail the
//     command.
//
// `--console` is passed explicitly rather than inferred from the command's URL:
// when the script is piped to bash there is no BASH_EXECUTION_STRING to read, and
// the old fallback assumed the console's HTTPS NodePort. A console behind
// plain HTTP needs the scheme and port the operator actually used.
func commandFor(origin, token, clusterName, pivotAPI, pivotAPIServer, imageRegistry, imageProject, imageTag string) string {
	scriptURL := fmt.Sprintf("%v%v/bootstrap/member-bootstrap.sh?token=%v&cluster=%v",
		origin, constants.ApiPathRoot+subPath, token, clusterName)
	command := fmt.Sprintf("(set -o pipefail; curl -fsSLk %q | bash -s -- --pivot %q --api-server %q --cluster %q --token %q --console %q",
		scriptURL, pivotAPI, pivotAPIServer, clusterName, token, origin)
	if imageRegistry != "" {
		command += fmt.Sprintf(" --image-registry %q", imageRegistry)
	}
	if imageProject != "" {
		command += fmt.Sprintf(" --image-project %q", imageProject)
	}
	if imageTag != "" {
		command += fmt.Sprintf(" --image-tag %q", imageTag)
	}
	return command + ")"
}
