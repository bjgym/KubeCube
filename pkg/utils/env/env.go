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

package env

import (
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/kubecube-io/kubecube/pkg/clog"
	"github.com/kubecube-io/kubecube/pkg/multicluster/client/config"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

type AuditSvcApi struct {
	URL          string
	Method       string
	Header       string
	AuditHeaders []string
}

func WardenImage() string {
	return os.Getenv("WARDEN_IMAGE")
}

func WardenInitImage() string {
	return os.Getenv("WARDEN_INIT_IMAGE")
}

func DependenceJobImage() string {
	return os.Getenv("DEPENDENCE_JOB_IMAGE")
}

func PivotCubeHost() string {
	return os.Getenv("PIVOT_CUBE_HOST")
}

func WardenRegisterModeEnable() string {
	v := os.Getenv("WARDEN_REGISTER_MODE_ENABLE")
	if v == "" {
		v = "false"
	}
	return v
}

func PivotCubeClusterIPSvc() string {
	r := os.Getenv("PIVOT_CUBE_CLUSTER_IP_SVC")
	if r == "" {
		r = constants.DefaultPivotCubeClusterIPSvc
	}
	return r
}

func AuditIsEnable() bool {
	r := os.Getenv("AUDIT_IS_ENABLE")
	if r == "false" {
		return false
	}
	return true
}

func AuditSVC() AuditSvcApi {
	r := os.Getenv("AUDIT_URL")
	h := os.Getenv("AUDIT_HEADER")
	if r == "" {
		r = constants.DefaultAuditURL
		h = "Content-Type=application/json;charset=UTF-8"
	}
	m := os.Getenv("AUDIT_METHOD")
	if m == "" {
		m = http.MethodPost
	}
	a := strings.Split(os.Getenv("AUDIT_HEADERS"), ",")
	return AuditSvcApi{r, m, h, a}
}

func AuditEventSource() string {
	r := os.Getenv("AUDIT_EVENT_SOURCE")
	if r == "" {
		r = "KubeCube"
	}
	return r
}

func JwtSecret() string {
	return os.Getenv("JWT_SECRET")
}

func ChartsDownload() string {
	r := os.Getenv("DOWNLOAD_CHARTS")
	if r == "" {
		r = "true"
	}
	return r
}

func ChartsDownloadUrl() string {
	return os.Getenv("DOWNLOAD_CHARTS_URL")
}

func AuditLanguage() string {
	l := os.Getenv("AUDIT_LANGUAGE")
	if l == "" {
		l = "en"
	}
	return l
}

func RetainMemberClusterResource() bool {
	res := os.Getenv("RETAIN_MEMBER_CLUSTER_RESOURCE")
	if res == "true" {
		return true
	}

	return false
}

func DetachedNamespaceLabelKey() string {
	return os.Getenv("DETACHED_NS_LABEL_KEY")
}

var (
	once          sync.Once
	cubeNamespace = "kubecube-system"
)

func CubeNamespace() string {
	once.Do(func() {
		ns, ok := os.LookupEnv("CUBE_NAMESPACE")
		if ok {
			cubeNamespace = ns
		}
		clog.Info("kubecube running in namespace %v", cubeNamespace)
	})
	return cubeNamespace
}

func GetClusterClientConfig() config.Config {
	qps := os.Getenv("CLUSTER_CLIENT_QPS")
	qpsFloat, err := strconv.ParseFloat(qps, 32)
	var qpsFloat32 float32
	if err != nil {
		qpsFloat32 = float32(5)
	} else {
		qpsFloat32 = float32(qpsFloat)
	}
	burst := os.Getenv("CLUSTER_CLIENT_BURST")
	burstInt, err := strconv.Atoi(burst)
	if err != nil {
		burstInt = 10
	}
	timeout := os.Getenv("CLUSTER_CLIENT_TIMEOUT_SECONDS")
	timeoutInt, err := strconv.Atoi(timeout)
	if err != nil {
		timeoutInt = 0
	}
	clusterCacheSyncEnable := os.Getenv("DISCOVERY_CACHE_SYNC_ENABLE")
	clusterCacheSyncEnableBool, err := strconv.ParseBool(clusterCacheSyncEnable)
	if err != nil {
		clusterCacheSyncEnableBool = false
	}
	clusterCacheSyncInterval := os.Getenv("DISCOVERY_CACHE_SYNC_PERIOD")
	clusterCacheSyncIntervalInt, err := strconv.Atoi(clusterCacheSyncInterval)
	if err != nil {
		clusterCacheSyncIntervalInt = 60
	}
	return config.Config{
		QPS:                      qpsFloat32,
		Burst:                    burstInt,
		TimeoutSecond:            timeoutInt,
		ClusterCacheSyncEnable:   clusterCacheSyncEnableBool,
		ClusterCacheSyncInterval: clusterCacheSyncIntervalInt,
	}
}

// The agent surface's own settings. They are read from the environment because
// that is where the chart puts them, and they are separate from the console's
// values because a token issued for a person must not be spendable by an agent
// and a signing key that leaks through one must not open the other.

// MCPTokenSecret is the key the agent surface signs and verifies session tokens
// with.
func MCPTokenSecret() string {
	return os.Getenv("MCP_TOKEN_SECRET")
}

// MCPDefaultSessionTTL bounds a session's life when the group does not ask for
// less. It is read in seconds.
func MCPDefaultSessionTTL() time.Duration {
	seconds, err := strconv.Atoi(os.Getenv("MCP_DEFAULT_SESSION_TTL_SECONDS"))
	if err != nil || seconds <= 0 {
		seconds = 2 * 60 * 60
	}
	return time.Duration(seconds) * time.Second
}

// MCPAwaitTimeout is how long one bounded wait may hold a request open. It is
// clamped to the 25 seconds the design allows, because a longer wait outlives
// the proxy chain in front of the platform.
func MCPAwaitTimeout() time.Duration {
	seconds, err := strconv.Atoi(os.Getenv("MCP_AWAIT_TIMEOUT_SECONDS"))
	if err != nil || seconds <= 0 || seconds > 25 {
		seconds = 25
	}
	return time.Duration(seconds) * time.Second
}

// MCPRateLimit reads the per-session call rate and burst.
func MCPRateLimit() (float64, int) {
	rps, err := strconv.ParseFloat(os.Getenv("MCP_RATE_LIMIT_RPS"), 64)
	if err != nil || rps <= 0 {
		rps = 5
	}
	burst, err := strconv.Atoi(os.Getenv("MCP_RATE_LIMIT_BURST"))
	if err != nil || burst <= 0 {
		burst = 10
	}
	return rps, burst
}

// MCPPermissionMax reads one of the per-session authorization caps by name, for
// example MCP_PERMISSION_MAX_GRANTS.
func MCPPermissionMax(name string, fallback int) int {
	value, err := strconv.Atoi(os.Getenv(name))
	if err != nil || value <= 0 {
		return fallback
	}
	return value
}

// AgentEnvironmentMCPURL is the public base URL of the optional agent
// environment's group-scoped MCP endpoint. Empty answers the relative path so
// a caller on the same origin as the console can still connect.
func AgentEnvironmentMCPURL() string {
	return strings.TrimRight(strings.TrimSpace(os.Getenv("AGENTENV_GROUP_MCP_URL")), "/")
}

// ImageRegistry, ImageProject and ImageTag describe where a member cluster
// pulls the platform images from during online onboarding. The pivot can serve
// them through its built-in registry; empty leaves the installer's own defaults
// in place. They use the installer's variable names so the two sides cannot
// drift.
func ImageRegistry() string {
	return strings.TrimSpace(os.Getenv("KUBECUBE_IMAGE_REGISTRY"))
}

func ImageProject() string {
	return strings.TrimSpace(os.Getenv("KUBECUBE_IMAGE_PROJECT"))
}

func ImageTag() string {
	return strings.TrimSpace(os.Getenv("KUBECUBE_IMAGE_TAG"))
}
