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

package cluster

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	v1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	userinfo "k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"

	clusterv1 "github.com/kubecube-io/kubecube/pkg/apis/cluster/v1"
	quotav1 "github.com/kubecube-io/kubecube/pkg/apis/quota/v1"
	tenantv1 "github.com/kubecube-io/kubecube/pkg/apis/tenant/v1"
	userv1 "github.com/kubecube-io/kubecube/pkg/apis/user/v1"
	"github.com/kubecube-io/kubecube/pkg/authorizer/rbac"
	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/clog"
	"github.com/kubecube-io/kubecube/pkg/multicluster"
	mgrclient "github.com/kubecube-io/kubecube/pkg/multicluster/client"
	"github.com/kubecube-io/kubecube/pkg/ownership"
	"github.com/kubecube-io/kubecube/pkg/quota"
	"github.com/kubecube-io/kubecube/pkg/utils/access"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/kubecube-io/kubecube/pkg/utils/errcode"
	"github.com/kubecube-io/kubecube/pkg/utils/kubeconfig"
	"github.com/kubecube-io/kubecube/pkg/utils/response"
	"github.com/kubecube-io/kubecube/pkg/utils/transition"
)

const subPath = "/clusters"

func (h *handler) AddApisTo(root *gin.Engine) {
	r := root.Group(constants.ApiPathRoot + subPath)
	r.GET("info", h.getClusterInfo)
	r.GET("/:cluster/monitor", h.getClusterMonitorInfo)
	r.GET("/:cluster/livedata", h.getClusterLivedata)
	r.GET("namespaces", h.getClusterNames)
	r.GET("resources", h.getClusterResource)
	r.GET("subnamespaces", h.getSubNamespaces)
	r.GET("capabilities", h.getOnboardCapabilities)
	r.POST("register", h.registerCluster)
	r.POST("add", h.addCluster)
	r.POST("/:cluster/retry", h.retryCluster)
	r.DELETE("/:cluster", h.removeCluster)
	r.POST("nsquota", h.createNsAndQuota)
	r.POST("nsquota/onboard", h.onboardNamespace)
	r.POST("nsquota/offboard", h.offboardNamespace)
	r.GET("cuberesourcequotas", h.getCubeResourceQuota)
}

type result struct {
	Total int           `json:"total"`
	Items []clusterInfo `json:"items"`
}

// clusterInfo contains meta info and livedata info
type clusterInfo struct {
	clusterMetaInfo
	clusterLivedataInfo
}

type clusterMetaInfo struct {
	// RegistrationUID changes if a name is reused for a new membership.
	RegistrationUID     string    `json:"registrationUID"`
	ClusterName         string    `json:"clusterName"`
	ClusterDescription  string    `json:"clusterDescription"`
	NetworkType         string    `json:"networkType"`
	HarborAddr          string    `json:"harborAddr"`
	IsMemberCluster     bool      `json:"isMemberCluster"`
	IsWritable          bool      `json:"isWritable"`
	CreateTime          time.Time `json:"createTime"`
	KubeApiServer       string    `json:"kubeApiServer"`
	Status              string    `json:"status"`
	IngressDomainSuffix string    `json:"ingressDomainSuffix,omitempty"`
	// AccessScope and ManagedNamespace carry the membership grain so a platform
	// component reading clusters/info can refuse work the grain does not host
	// (for example an agent environment needs a cluster-grain member).
	AccessScope      string            `json:"accessScope,omitempty"`
	ManagedNamespace string            `json:"managedNamespace,omitempty"`
	Labels           map[string]string `json:"labels,omitempty"`
	Annotations      map[string]string `json:"annotations,omitempty"`

	// How this cluster came to be part of the platform, and what kind of
	// credential the pivot holds for it. Both are read-only and derived; see
	// onboard_mode.go.
	transportMeta
}

type clusterLivedataInfo struct {
	NodeCount      int `json:"nodeCount"`
	NodeReadyCount int `json:"nodeReadyCount"`
	// NamespaceCount is the total namespace count the credential can list;
	// namespace-grain members cannot list namespaces cluster-wide, so it stays
	// zero there while ManagedNamespaceCount names their one managed namespace.
	NamespaceCount        int `json:"namespaceCount"`
	ManagedNamespaceCount int `json:"managedNamespaceCount"`
	UsedCPU               int `json:"usedCpu"`
	TotalCPU              int `json:"totalCpu"`
	UsedMem               int `json:"usedMem"`
	TotalMem              int `json:"totalMem"`
	TotalStorage          int `json:"totalStorage"`
	UsedStorage           int `json:"usedStorage"`
	TotalStorageEphemeral int `json:"totalStorageEphemeral"`
	UsedStorageEphemeral  int `json:"usedStorageEphemeral"`
	TotalGpu              int `json:"totalGpu"`
	UsedGpu               int `json:"usedGpu"`
	UsedCPURequest        int `json:"usedCpuRequest"`
	UsedCPULimit          int `json:"usedCpuLimit"`
	UsedMemRequest        int `json:"usedMemRequest"`
	UsedMemLimit          int `json:"usedMemLimit"`
}

type handler struct {
	rbac.Interface
	mgrclient.Client
}

func NewHandler() *handler {
	h := new(handler)
	h.Interface = rbac.NewDefaultResolver(constants.LocalCluster)
	h.Client = clients.Interface().Kubernetes(constants.LocalCluster)
	return h
}

// rejectNamespaceGrainSpace refuses the tenancy space/quota endpoints for a
// namespace-grain member. Its namespace is owned by the external credential,
// not adopted into a KubeCube tenant/project, and the credential holds no
// permission to create namespaces or quotas at cluster scope; a clear refusal
// is better than a raw Forbidden from a cluster-wide cache list.
func rejectNamespaceGrainSpace(c *gin.Context, cluster string) bool {
	if _, isNamespaceGrain := multicluster.NamespaceGrainOf(cluster); !isNamespaceGrain {
		return false
	}
	response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest,
		"namespace-grain member %q is managed through its submitted namespace credential; space onboarding, release and quota management do not apply to it", cluster))
	return true
}

// getClusterInfo get cluster details by cluster name
// @Summary Show cluster info
// @Description get cluster info by cluster name or project name, non query params means all clusters info
// @Tags cluster
// @Param cluster query string false "cluster info search by cluster name"
// @Param project query string false "cluster info search by project name"
// @Param status query string false "cluster info search by cluster status"
// @Success 200 {object} result "{"total":3,"items":[{"clusterName":"member-1","clusterDescription":"this is member cluster","networkType":"calico","harborAddr":"","isMemberCluster":true,"createTime":"2022-05-06T11:33:15+08:00","kubeApiServer":"https://10.173.33.3:6443","status":"normal","nodeCount":1,"namespaceCount":19,"usedCpu":549,"totalCpu":8000,"usedMem":7276,"totalMem":16648,"totalStorage":0,"usedStorage":0,"totalStorageEphemeral":42208,"usedStorageEphemeral":0,"totalGpu":0,"usedGpu":0,"usedCpuRequest":3300,"usedCpuLimit":4200,"usedMemRequest":3874,"usedMemLimit":7265},{"clusterName":"pivot-cluster","clusterDescription":"There is a pivot cluster dating with KubeCube","networkType":"","harborAddr":"","isMemberCluster":false,"createTime":"2022-04-28T14:41:26+08:00","kubeApiServer":"10.173.33.2:6443","status":"normal","nodeCount":1,"namespaceCount":18,"usedCpu":886,"totalCpu":8000,"usedMem":8996,"totalMem":16648,"totalStorage":0,"usedStorage":0,"totalStorageEphemeral":42208,"usedStorageEphemeral":0,"totalGpu":0,"usedGpu":0,"usedCpuRequest":3000,"usedCpuLimit":3900,"usedMemRequest":3469,"usedMemLimit":6860},{"clusterName":"member-2","clusterDescription":"this is member cluster","networkType":"calico","harborAddr":"","isMemberCluster":true,"createTime":"2022-04-28T16:12:13+08:00","kubeApiServer":"10.173.33.4:6443","status":"normal","nodeCount":1,"namespaceCount":19,"usedCpu":929,"totalCpu":8000,"usedMem":7187,"totalMem":16648,"totalStorage":0,"usedStorage":0,"totalStorageEphemeral":42208,"usedStorageEphemeral":0,"totalGpu":0,"usedGpu":0,"usedCpuRequest":3000,"usedCpuLimit":3900,"usedMemRequest":3469,"usedMemLimit":6860}]}"
// @Failure 500 {object} errcode.ErrorInfo
// @Router /api/v1/cube/clusters/info  [get]
func (h *handler) getClusterInfo(c *gin.Context) {
	var (
		cli         = h.Client
		ctx         = c.Request.Context()
		clusterList = clusterv1.ClusterList{}

		pageNum  int
		pageSize int
		err      error
	)

	clusterName := c.Query("cluster")
	clusterStatus := c.Query("status")
	projectName := c.Query("project")
	nodeLabelSelector := c.Query("nodeLabelSelector")
	pruneInfo := c.Query("prune")

	// parse paginate params if had
	if c.Query("pageNum") != "" && c.Query("pageSize") != "" {
		pageNum, err = strconv.Atoi(c.Query("pageNum"))
		if err != nil {
			response.FailReturn(c, errcode.BadRequest(err))
			return
		}
		pageSize, err = strconv.Atoi(c.Query("pageSize"))
		if err != nil {
			response.FailReturn(c, errcode.BadRequest(err))
			return
		}
	}

	start := time.Now()

	switch {
	// find cluster by given name
	case len(clusterName) > 0:
		key := types.NamespacedName{Name: clusterName}
		cluster := clusterv1.Cluster{}
		err := cli.Direct().Get(ctx, key, &cluster)
		if err != nil {
			response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest, "get cluster failed: %v", err))
			return
		}
		clusterList.Items = []clusterv1.Cluster{cluster}
	// give back all clusters by default
	default:
		clusters := clusterv1.ClusterList{}
		err := cli.Direct().List(ctx, &clusters)
		if err != nil {
			response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest, "list cluster failed: %v", err))
			return
		}
		clusterList = clusters
	}

	clog.Info("list cluster len(%v) cost time: %v", len(clusterList.Items), time.Now().Sub(start))

	if len(projectName) > 0 {
		clusterList, err = filterClustersByProject(ctx, clusterList, projectName)
		if err != nil {
			response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest, "get clusters by given project %v failed: %v", projectName, err))
			return
		}
	}

	selector, err := labels.Parse(nodeLabelSelector)
	if err != nil {
		response.FailReturn(c, errcode.ParamsInvalid(err))
		return
	}

	opts := clusterInfoOpts{
		pruneInfo:         pruneInfo == "true",
		statusFilter:      clusterStatus,
		nodeLabelSelector: selector,
		pageNum:           pageNum,
		pageSize:          pageSize,
	}

	res := result{Total: len(clusterList.Items)}

	infos, err := makeClusterInfos(c.Request.Context(), clusterList, opts)
	if err != nil {
		response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest, err.Error()))
		return
	}

	res.Items = infos

	response.SuccessReturn(c, res)
	return
}

type monitorInfo struct {
	NamespaceCount        int `json:"namespaceCount"`
	NodeCount             int `json:"nodeCount"`
	TotalCPU              int `json:"totalCpu"`
	UsedCPU               int `json:"usedCpu"`
	TotalMem              int `json:"totalMem"`
	UsedMem               int `json:"usedMem"`
	TotalStorage          int `json:"totalStorage"`
	UsedStorage           int `json:"usedStorage"`
	TotalStorageEphemeral int `json:"totalStorageEphemeral"`
	UsedStorageEphemeral  int `json:"usedStorageEphemeral"`
	TotalGpu              int `json:"totalGpu"`
	UsedGpu               int `json:"usedGpu"`
}

// getClusterMonitorInfo fetch resource used infos of specified cluster.
// temp not be used
func (h *handler) getClusterMonitorInfo(c *gin.Context) {
	cluster := c.Param("cluster")
	if len(cluster) == 0 {
		response.FailReturn(c, errcode.InvalidBodyFormat)
		return
	}

	info, err := makeMonitorInfo(c.Request.Context(), cluster)
	if err != nil {
		response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest, err.Error()))
		return
	}

	response.SuccessReturn(c, info)
}

// getClusterLivedata fetch livedata infos of specified cluster.
// temp not be used
func (h *handler) getClusterLivedata(c *gin.Context) {
	nodeLabelSelector := c.Query("nodeLabelSelector")
	cluster := c.Param("cluster")
	if len(cluster) == 0 {
		response.FailReturn(c, errcode.InvalidBodyFormat)
		return
	}

	selector, err := labels.Parse(nodeLabelSelector)
	if err != nil {
		response.FailReturn(c, errcode.ParamsInvalid(err))
		return
	}

	cli := clients.Interface().Kubernetes(cluster)
	if cli == nil {
		response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest, "cluster %v abnormal", cluster))
		return
	}

	info, err := makeLivedataInfo(c.Request.Context(), cli, cluster, clusterInfoOpts{nodeLabelSelector: selector})
	if err != nil {
		response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest, err.Error()))
		return
	}

	response.SuccessReturn(c, info)
}

// getClusterNames get cluster name where the namespace work in
// @Summary Show all clusters bind to namespace
// @Description get cluster name where the namespace work in
// @Tags cluster
// @Param namespace query string false "clusters search by namespace"
// @Success 200 {object} map[string]interface{} "{"items":["member-2","member-1","pivot-cluster"],"total":3}"
// @Failure 500 {object} errcode.ErrorInfo
// @Router /api/v1/cube/clusters/namespaces  [get]
func (h *handler) getClusterNames(c *gin.Context) {
	var (
		namespace    = c.Query("namespace")
		ctx          = c.Request.Context()
		clusterNames []string
	)

	if len(namespace) > 0 {
		clusters, err := getClustersByNamespace(namespace, ctx)
		if err != nil {
			response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest, err.Error()))
			return
		}
		clusterNames = clusters
	} else {
		clusterNames = listClusterNames()
	}

	sort.SliceStable(clusterNames, func(i, j int) bool {
		return clusterNames[i] < clusterNames[j]
	})

	res := map[string]interface{}{
		"total": len(clusterNames),
		"items": clusterNames,
	}

	response.SuccessReturn(c, res)
}

// getClusterResource get allocate resource of cluster
// @Summary Get allocate resource of cluster
// @Description get allocate resource of cluster
// @Tags cluster
// @Param cluster query string true "allocate resource search by cluster"
// @Success 200 {object} map[string]interface{} "{"assignedCpu":"4","assignedGpu":"0","assignedMem":"4000Mi","capacityCpu":"8","capacityGpu":"0","capacityMem":"15876Mi"}"
// @Failure 500 {object} errcode.ErrorInfo
// @Router /api/v1/cube/clusters/resources  [get]
func (h *handler) getClusterResource(c *gin.Context) {
	cluster := c.Query("cluster")
	nodeLabelSelector := c.Query("nodeLabelSelector")
	cli := clients.Interface().Kubernetes(cluster)
	if cli == nil {
		response.FailReturn(c, errcode.ClusterNotFoundError(cluster))
		return
	}

	selector, err := labels.Parse(nodeLabelSelector)
	if err != nil {
		response.FailReturn(c, errcode.ParamsInvalid(err))
		return
	}

	nodes := v1.NodeList{}
	err = cli.Cache().List(c.Request.Context(), &nodes, &client.ListOptions{LabelSelector: selector})
	if err != nil {
		response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest, "get cluster %v nodes failed: %v", cluster, err))
	}

	capacityCpu := quota.ZeroQ()
	capacityMem := quota.ZeroQ()
	capacityGpu := quota.ZeroQ()

	for _, v := range nodes.Items {
		capacityCpu.Add(*v.Status.Capacity.Cpu())
		capacityMem.Add(*v.Status.Capacity.Memory())
		nodeGpu, ok := v.Status.Capacity[constants.GpuNvidia]
		if ok {
			capacityGpu.Add(nodeGpu)
		}
	}

	assignedCpu, assignedMem, assignedGpu, err := getAssignedResource(cli, cluster)
	if err != nil {
		response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest, err.Error()))
		return
	}

	res := map[string]interface{}{
		"capacityCpu": capacityCpu,
		"assignedCpu": assignedCpu,
		"assignedMem": assignedMem,
		"capacityGpu": capacityGpu,
		"assignedGpu": assignedGpu,
		"capacityMem": capacityMem,
	}

	response.SuccessReturn(c, res)
}

type respBody struct {
	Namespace     string       `json:"namespace"`
	Cluster       string       `json:"cluster"`
	ClusterName   string       `json:"clusterName,omitempty"`
	Project       string       `json:"project"`
	Tenant        string       `json:"tenant"`
	NamespaceBody v1.Namespace `json:"namespaceBody"`

	// Unmanaged marks a namespace no tenant or project owns. It is only ever set
	// for a platform administrator, and it is what tells the console to show the
	// namespace without a project or a tenant rather than as a broken one.
	Unmanaged bool `json:"unmanaged,omitempty"`

	// QuotaMissing marks a space that holds no ResourceQuota of its own. A space
	// may be adopted without one — onboarding allows it — and the console then
	// offers to create one rather than to edit a quota that is not there. Only a
	// space is expected to have one, so a tenant's or a project's own namespace
	// never sets it, and neither does a namespace the platform does not own.
	QuotaMissing bool `json:"quotaMissing,omitempty"`
}

// getSubNamespaces lists every namespace the caller can see: managed tenant,
// project and space namespaces, plus unowned namespaces for platform admins.
// @Summary Get sub namespace
// @Description get sub namespaces by tenant
// @Tags cluster
// @Param tenant query string false "list sub namespaces by tenant"
// @Param cluster query string false "list sub namespaces in the given cluster"
// @Success 200 {object} map[string]interface{} "{"items":[{"namespace":"ns-3","cluster":"member-1","project":"project-2","namespaceBody":{"metadata":{"name":"ns-3","uid":"8b557f42-dcda-4555-bfba-4bc448b4d66f","resourceVersion":"862129","creationTimestamp":"2022-04-28T08:18:35Z","labels":{"hnc.x-k8s.io/included-namespace":"true","kubecube-project-project-2.tree.hnc.x-k8s.io/depth":"1","kubecube-tenant-tenant-2.tree.hnc.x-k8s.io/depth":"2","kubecube.hnc.x-k8s.io/project":"project-2","kubecube.hnc.x-k8s.io/tenant":"tenant-2","kubernetes.io/metadata.name":"ns-3","ns-3.tree.hnc.x-k8s.io/depth":"0"},"annotations":{"hnc.x-k8s.io/subnamespace-of":"kubecube-project-project-2"},"managedFields":[{"manager":"manager","operation":"Update","apiVersion":"v1","time":"2022-05-06T03:33:37Z","fieldsType":"FieldsV1","fieldsV1":{"f:metadata":{"f:annotations":{".":{},"f:hnc.x-k8s.io/subnamespace-of":{}},"f:labels":{".":{},"f:kubecube-project-project-2.tree.hnc.x-k8s.io/depth":{},"f:kubecube-tenant-tenant-2.tree.hnc.x-k8s.io/depth":{},"f:kubecube.hnc.x-k8s.io/project":{},"f:kubecube.hnc.x-k8s.io/tenant":{},"f:kubernetes.io/metadata.name":{},"f:ns-3.tree.hnc.x-k8s.io/depth":{}}}}}]},"spec":{"finalizers":["kubernetes"]},"status":{"phase":"Active"}}},{"namespace":"ns-2","cluster":"member-2","project":"project-2","namespaceBody":{"metadata":{"name":"ns-2","uid":"8924ca69-c309-4e94-a55b-893b21ffde17","resourceVersion":"2270","creationTimestamp":"2022-04-28T08:18:23Z","labels":{"hnc.x-k8s.io/included-namespace":"true","kubecube-project-project-2.tree.hnc.x-k8s.io/depth":"1","kubecube-tenant-tenant-2.tree.hnc.x-k8s.io/depth":"2","kubecube.hnc.x-k8s.io/project":"project-2","kubecube.hnc.x-k8s.io/tenant":"tenant-2","kubernetes.io/metadata.name":"ns-2","ns-2.tree.hnc.x-k8s.io/depth":"0"},"annotations":{"hnc.x-k8s.io/subnamespace-of":"kubecube-project-project-2"},"managedFields":[{"manager":"manager","operation":"Update","apiVersion":"v1","time":"2022-04-28T08:18:23Z","fieldsType":"FieldsV1","fieldsV1":{"f:metadata":{"f:annotations":{".":{},"f:hnc.x-k8s.io/subnamespace-of":{}},"f:labels":{".":{},"f:kubecube-project-project-2.tree.hnc.x-k8s.io/depth":{},"f:kubecube-tenant-tenant-2.tree.hnc.x-k8s.io/depth":{},"f:kubecube.hnc.x-k8s.io/project":{},"f:kubecube.hnc.x-k8s.io/tenant":{},"f:kubernetes.io/metadata.name":{},"f:ns-2.tree.hnc.x-k8s.io/depth":{}}}}}]},"spec":{"finalizers":["kubernetes"]},"status":{"phase":"Active"}}}],"total":2}"
// @Failure 500 {object} errcode.ErrorInfo
// @Router /api/v1/cube/clusters/subnamespaces  [get]
func (h *handler) getSubNamespaces(c *gin.Context) {
	fuzzyName := c.Query("fuzzyname")
	tenantArray := c.Query("tenant")
	tenantList := strings.Split(tenantArray, "|")
	if len(tenantArray) == 0 {
		tenantList = nil
	}
	ctx := c.Request.Context()
	clusters := multicluster.Interface().FuzzyCopy()
	requestedCluster := c.Query("cluster")
	if requestedCluster != "" {
		cluster, ok := clusters[requestedCluster]
		if !ok {
			response.FailReturn(c, errcode.BadRequest(fmt.Errorf("cluster %v not found", requestedCluster)))
			return
		}
		clusters = map[string]*multicluster.FuzzyCluster{requestedCluster: cluster}
	}

	userName := c.Query("user")
	if len(userName) == 0 {
		userName = c.GetString(constants.UserName)
	}

	user := &userv1.User{}
	err := h.Cache().Get(ctx, types.NamespacedName{Name: userName}, user)
	if err != nil {
		response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest, err.Error()))
		return
	}

	// list every namespace the platform owns
	listFunc := listAllManagedNsFunc(ctx)

	// narrow it to the given tenants
	if len(tenantList) > 0 {
		listFunc = listManagedNsByTenantsFunc(ctx, tenantList)
	}

	items := make([]respBody, 0)

	// search in every cluster
	for _, cluster := range clusters {
		if raw := cluster.RawCluster; raw != nil && raw.Spec.AccessScope == clusterv1.NamespaceScope {
			// A namespace-grain credential cannot list namespaces or quotas
			// cluster-wide, so the usual inventory calls would return Forbidden
			// and take the entire namespace page down. The grain has exactly one
			// namespace; read it directly. It is unowned, so like any unowned
			// namespace it is shown only to platform administrators, who are the
			// only callers allowed to operate the member.
			if !userv1.IsPlatformAdmin(user) || len(tenantList) > 0 {
				continue
			}
			managed := raw.Spec.ManagedNamespace
			if managed == "" {
				continue
			}
			if fuzzyName != "" && !strings.Contains(managed, fuzzyName) {
				continue
			}
			clusterName := raw.Annotations[constants.CubeCnAnnotation]
			if len(clusterName) == 0 {
				clusterName = cluster.Name
			}
			ns := v1.Namespace{}
			if err := cluster.Client.Direct().Get(ctx, types.NamespacedName{Name: managed}, &ns); err != nil {
				clog.Warn("read managed namespace %v of namespace-grain cluster %v: %v", managed, cluster.Name, err)
				continue
			}
			if !ns.DeletionTimestamp.IsZero() {
				continue
			}
			items = append(items, respBody{
				Namespace:     managed,
				Cluster:       cluster.Name,
				ClusterName:   clusterName,
				Unmanaged:     true,
				NamespaceBody: ns,
			})
			continue
		}

		cli := cluster.Client
		nsList, err := listFunc(cli) // these namespaces contain project ns and ns under project
		if err != nil {
			response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest, err.Error()))
			return
		}

		clusterName := cluster.Name
		if cluster.RawCluster != nil {
			clusterName = cluster.RawCluster.Annotations[constants.CubeCnAnnotation]
		}
		if len(clusterName) == 0 {
			clusterName = cluster.Name
		}

		// Which namespaces are accounted for, asked once for the whole cluster: a
		// space's quota is read per row otherwise, and onboarding may leave one out.
		quotaNamespaces, err := namespacesWithQuota(ctx)(cli)
		if err != nil {
			response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest, err.Error()))
			return
		}

		for _, ns := range nsList.Items {
			if !ns.ObjectMeta.DeletionTimestamp.IsZero() {
				continue
			}

			// The console's namespace inventory includes every managed level:
			// tenant, project and space, plus the unowned namespaces below.
			tenant, ok := ownership.TenantOf(&ns)
			if !ok {
				continue
			}
			project, _ := ownership.ProjectOf(&ns)

			if fuzzyName != "" && !strings.Contains(ns.Name, fuzzyName) {
				continue
			}

			// only care about ns under project that the userName can see; a
			// platform administrator sees the whole tree, as it does below for
			// the namespaces the platform does not own.
			if !userv1.IsPlatformAdmin(user) &&
				!transition.UserBelongsToTenant(user, tenant) &&
				!transition.UserBelongsToProject(user, project) {
				continue
			}

			item := respBody{
				Namespace:     ns.Name,
				Cluster:       cluster.Name,
				ClusterName:   clusterName,
				Project:       project,
				Tenant:        tenant,
				NamespaceBody: ns,
				QuotaMissing:  !quotaNamespaces[ns.Name] && isSpace(&ns),
			}

			items = append(items, item)
		}

		// A platform administrator also sees the namespaces the platform does not
		// own, marked as unmanaged: they exist, they are simply not part of any
		// tenant. Nobody else is shown them, because they belong to no scope a
		// tenant or project user could be a member of.
		if userv1.IsPlatformAdmin(user) && len(tenantList) == 0 {
			unowned, err := listUnownedNsFunc(ctx)(cli)
			if err != nil {
				response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest, err.Error()))
				return
			}

			for _, ns := range unowned.Items {
				if !ns.DeletionTimestamp.IsZero() {
					continue
				}
				if fuzzyName != "" && !strings.Contains(ns.Name, fuzzyName) {
					continue
				}

				items = append(items, respBody{
					Namespace:     ns.Name,
					Cluster:       cluster.Name,
					ClusterName:   clusterName,
					Unmanaged:     true,
					NamespaceBody: ns,
				})
			}
		}
	}

	sort.SliceStable(items, func(i, j int) bool {
		return items[i].NamespaceBody.CreationTimestamp.Time.After(items[j].NamespaceBody.CreationTimestamp.Time)
	})

	res := map[string]interface{}{
		"total": len(items),
		"items": items,
	}

	response.SuccessReturn(c, res)
}

// scriptData is the body the console sends to onboard a cluster by having the
// pivot install its own resources into it.
//
// The name is older than the endpoint: it used to render an install script. What
// it carries now is the cluster record the console builds plus the kubeconfig the
// pivot needs to reach the cluster with, which is why every field here is a
// decision somebody made in the dialog and nothing is derived.
type scriptData struct {
	ClusterName string `json:"clusterName"`
	// ClusterDisplayName is the name the console shows, stamped as the cn-name
	// annotation. It is optional: without it the cluster is listed under its
	// identifier, which is the shape every reader already falls back to.
	ClusterDisplayName string `json:"clusterDisplayName,omitempty"`
	KubeConfig         string `json:"kubeConfig"`
	K8sEndpoint        string `json:"k8sEndpoint,omitempty"`
	NetworkType        string `json:"networkType,omitempty"`
	Description        string `json:"description,omitempty"`
	HarborAddr         string `json:"harborAddr,omitempty"`
	// AccessScope and ManagedNamespace select the membership grain. Empty
	// AccessScope is "cluster": today's behavior, where the platform installs
	// its own resources into the target cluster and the credential must be
	// able to write cluster-scoped objects. "namespace" owns exactly one
	// namespace of a cluster the platform does not manage, and the credential
	// may hold no cluster-scoped verbs at all — admission verifies that with a
	// dry-run of exactly the objects the grain will create.
	AccessScope      string `json:"accessScope,omitempty"`
	ManagedNamespace string `json:"managedNamespace,omitempty"`
}

// addCluster onboard a cluster by installing the platform's own resources into it
// @Summary Add cluster
// @Description onboard a cluster by installing the platform's member-side resources into it. Requires a kubeconfig with cluster-administrator rights in the target cluster, and a pivot that is not in register mode.
// @Tags cluster
// @Param scriptData body scriptData true "new cluster raw data"
// @Success 200 {string} string "success"
// @Failure 400 {object} errcode.ErrorInfo
// @Failure 500 {object} errcode.ErrorInfo
// @Router /api/v1/cube/clusters/addCluster  [post]
func (h *handler) addCluster(c *gin.Context) {
	const (
		// The CNI the platform installs by default. It is metadata on the
		// cluster record, not a constraint: a member cluster may run any CNI,
		// and the platform never assumes one.
		defaultNetworkType = "cilium"
		defaultDescription = "this is member cluster"
	)

	// Refused before the body is read: on a platform in register mode the
	// reconciler returns before its first write, so accepting this request would
	// create a Cluster object that stays in `processing` forever. The console is
	// answered with the structured reason so it can offer the other path.
	if !pushOnboardAvailable() {
		response.FailReturnData(c, errcode.CustomReturn(http.StatusBadRequest,
			"this platform is in register mode (WARDEN_REGISTER_MODE_ENABLE=true), so it does not install resources into clusters: install the member side in the target cluster and let its warden register it, or ask an operator to turn register mode off"),
			map[string]interface{}{
				"onboardMode":          string(onboardModeRegister),
				"pushOnboardAvailable": false,
			})
		return
	}

	d := scriptData{}
	err := c.ShouldBindJSON(&d)
	if err != nil {
		response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest, err.Error()))
		return
	}

	if len(d.ClusterName) == 0 {
		response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest, "clusterName is required"))
		return
	}

	if len(d.Description) == 0 {
		d.Description = defaultDescription
	}

	if len(d.NetworkType) == 0 {
		d.NetworkType = defaultNetworkType
	}

	kubeConfig, err := base64.StdEncoding.DecodeString(d.KubeConfig)
	if err != nil {
		response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest, "kubeConfig invalid: %v", err))
		return
	}

	config, err := kubeconfig.LoadKubeConfigFromBytes(kubeConfig)
	if err != nil {
		response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest, "kubeConfig invalid: %v", err))
		return
	}

	// The membership grain is decided here, at admission, because it is the
	// one place a credential that cannot succeed can still be answered with a
	// sentence. A cluster-grain member needs cluster-scoped verbs the moment
	// the controller deploys its CRDs; a namespace-grain member needs exactly
	// the namespace-scoped verbs its install set uses. Both are verified with
	// dry-run creates against the submitted credential, so neither grain can
	// enter the state where the record exists and the controller loops on
	// Forbidden with the reason visible only in cube's logs.
	var accessScope clusterv1.ClusterAccessScope
	var anchor *clusterv1.MemberAnchor
	switch clusterv1.ClusterAccessScope(d.AccessScope) {
	case "", clusterv1.ClusterScope:
		accessScope = clusterv1.ClusterScope
		if d.ManagedNamespace != "" {
			response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest,
				"managedNamespace only applies to a namespace-grain member (accessScope=%q); omit it for a cluster-grain onboarding", clusterv1.NamespaceScope))
			return
		}
		if err := clusterGrainPreflight(c.Request.Context(), config); err != nil {
			response.FailReturnData(c, errcode.CustomReturn(http.StatusForbidden, err.Error()),
				map[string]interface{}{"accessScope": string(clusterv1.ClusterScope), "preflight": "failed"})
			return
		}
	case clusterv1.NamespaceScope:
		accessScope = clusterv1.NamespaceScope
		anchor, err = namespaceGrainPreflight(c.Request.Context(), kubeConfig, d.ManagedNamespace)
		if err != nil {
			response.FailReturnData(c, errcode.CustomReturn(http.StatusForbidden, err.Error()),
				map[string]interface{}{"accessScope": string(clusterv1.NamespaceScope), "managedNamespace": d.ManagedNamespace, "preflight": "failed"})
			return
		}
	default:
		response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest,
			"accessScope must be %q (the default) or %q, got %q", clusterv1.ClusterScope, clusterv1.NamespaceScope, d.AccessScope))
		return
	}

	if len(d.K8sEndpoint) == 0 {
		d.K8sEndpoint = config.Host
	}

	cluster := &clusterv1.Cluster{
		ObjectMeta: objectMetaWithDisplayName(d.ClusterName, d.ClusterDisplayName),
		Spec: clusterv1.ClusterSpec{
			KubeConfig:            kubeConfig,
			KubernetesAPIEndpoint: config.Host,
			IsMemberCluster:       true,
			AccessScope:           accessScope,
			ManagedNamespace:      d.ManagedNamespace,
			// The push path never set this, so every cluster it onboarded was
			// reported as not writable and no workload was ever placed on it by
			// anything that selects a writable cluster (the agent runtime's app
			// registry is one such caller). A cluster the platform installs its
			// own agent into is writable by definition — and so is one the
			// platform is handed full rights to one namespace of.
			IsWritable:  true,
			Description: d.Description,
		},
	}
	if anchor != nil {
		cluster.Status.Anchor = anchor
		cluster.Status.VerifiedLevel = clusterv1.LevelRecorded
	}
	stampOnboardMode(cluster, onboardModePush)

	if len(d.NetworkType) > 0 {
		cluster.Spec.NetworkType = d.NetworkType
	}

	if len(d.HarborAddr) > 0 {
		cluster.Spec.HarborAddr = d.HarborAddr
	}

	// The version window is checked from the kubeconfig the caller pasted —
	// but a kubeconfig states an endpoint, not a version, so on this path the
	// check has nothing to read until the warden's first heartbeat lands a
	// live CapabilityProfile. Called anyway so the contract is in place; an
	// empty version adds no note.
	if note := checkVersionWindow(cluster, ""); note != "" {
		clog.Info("onboarding %v: %v", d.ClusterName, note)
	}

	if access := access.AllowAccess(constants.LocalCluster, c.Request, constants.CreateVerb, cluster); !access {
		response.FailReturn(c, errcode.ForbiddenErr)
		return
	}

	err = h.Direct().Create(c.Request.Context(), cluster)
	if err != nil {
		// A taken identifier is reported rather than swallowed. It used to be
		// logged and answered with success, so a second onboarding of the same
		// name silently discarded the kubeconfig the caller just pasted and left
		// the dialog claiming the cluster had been added.
		if errors.IsAlreadyExists(err) {
			response.FailReturnData(c, errcode.CustomReturn(http.StatusConflict,
				"a cluster named %v already exists; remove its record first, or register it again from the cluster side", d.ClusterName),
				map[string]interface{}{"clusterName": d.ClusterName})
			return
		}
		response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest, err.Error()))
		return
	}

	// The Cluster CRD has a status subresource: the anchor written on the
	// object above is discarded by Create. Write it in a separate status update
	// so the record carries the identity it was admitted against. The controller
	// backfills the same triple if this update is lost to a race.
	if anchor != nil {
		err = retry.RetryOnConflict(retry.DefaultRetry, func() error {
			fresh := &clusterv1.Cluster{}
			if err := h.Direct().Get(c.Request.Context(), client.ObjectKey{Name: cluster.Name}, fresh); err != nil {
				return err
			}
			if fresh.Status.Anchor != nil && fresh.Status.Anchor.NamespaceUID != "" {
				return nil
			}
			fresh.Status.Anchor = anchor
			fresh.Status.VerifiedLevel = clusterv1.LevelRecorded
			return h.Direct().Status().Update(c.Request.Context(), fresh)
		})
		if err != nil {
			clog.Warn("persist namespace-grain anchor for cluster %v failed (the controller will retry): %v", cluster.Name, err)
		}
	}

	response.SuccessJsonReturn(c, "success")
}

// registerCluster is a callback api for add cluster to pivot cluster
//
// The body is the cluster's own statement of itself, written by its warden from
// what the chart gave it; the pivot stamps the mode it arrived by, because only
// this endpoint receives a registration. What the cluster says about its own name
// is kept: the warden has no display name to send, so none is invented here.
func (h *handler) registerCluster(c *gin.Context) {
	cluster := &clusterv1.Cluster{}
	err := c.ShouldBindJSON(cluster)
	if err != nil {
		clog.Error(err.Error())
		response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest, err.Error()))
		return
	}

	if cluster.Name == "" {
		response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest, "cluster metadata.name is required"))
		return
	}

	// Only a member that joined is marked. The pivot's own warden reaches this
	// endpoint with inMemberCluster=false, and it is the control plane rather than
	// a cluster that was onboarded, so it carries no mode.
	if cluster.Spec.IsMemberCluster {
		stampOnboardMode(cluster, onboardModeRegister)
	}

	// The registration carries the warden's collected profile when it has one;
	// its git version is the honest input for the window check, and the profile
	// itself is the cluster's first durable answer — persisted with the object
	// rather than waiting for the first heartbeat to repeat it.
	if git := registrationGitVersion(cluster); git != "" {
		if note := checkVersionWindow(cluster, git); note != "" {
			clog.Info("registering %v: %v", cluster.Name, note)
		}
	}

	err = h.Direct().Create(c.Request.Context(), cluster)
	if err != nil {
		if errors.IsAlreadyExists(err) {
			// Registration is idempotent on purpose: a warden restarts, and the
			// membership it already reported is not an error. It is not silent
			// either — the log says a second statement of the same cluster arrived.
			clog.Info("cluster %v registered again; keeping the record already on the pivot", cluster.Name)
		} else {
			response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest, err.Error()))
			return
		}
	}

	response.SuccessJsonReturn(c, "success")
}

// getOnboardCapabilities answers what onboarding paths this platform offers, so
// the console renders one dialog instead of discovering the unavailable path
// from a refusal.
// @Summary Show onboarding capabilities
// @Description report whether this pivot pushes its own resources into clusters, and which path the console should offer by default
// @Tags cluster
// @Success 200 {object} onboardCapabilities "{&quot;pushAvailable&quot;:false,&quot;defaultMode&quot;:&quot;register&quot;}"
// @Failure 500 {object} errcode.ErrorInfo
// @Router /api/v1/cube/clusters/capabilities  [get]
func (h *handler) getOnboardCapabilities(c *gin.Context) {
	response.SuccessReturn(c, capabilitiesOf())
}

// nsAndQuota is the body both space paths bind: the namespace to create or
// adopt, and the quota to give it.
//
// ResourceQuota is a pointer and may bind nil, which is a space without a quota
// rather than a malformed request. Both handlers accept that shape — see
// onboardNamespace for why an administrator would want it.
type nsAndQuota struct {
	Cluster       string                   `json:"cluster"`
	Space         *transition.SpaceRequest `json:"space"`
	ResourceQuota *v1.ResourceQuota        `json:"resourceQuota,omitempty"`
}

// createNsAndQuota create quota when rbac was spread to new namespace
// @Summary create subNamespace and resourceQuota
// @Description create subNamespace and, when the body carries one, its resourceQuota
// @Tags cluster
// @Param nsAndQuota body nsAndQuota true "ns and quota data"
// @Success 200 {string} string "success"
// @Failure 400 {object} errcode.ErrorInfo
// @Failure 500 {object} errcode.ErrorInfo
// @Router /api/v1/cube/clusters/nsquota  [post]
func (h *handler) createNsAndQuota(c *gin.Context) {
	data := &nsAndQuota{}
	err := c.ShouldBindJSON(data)
	if err != nil {
		response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest, err.Error()))
		return
	}

	username := c.GetString(constants.UserName)
	cli := clients.Interface().Kubernetes(data.Cluster)
	ctx := c.Request.Context()

	if rejectNamespaceGrainSpace(c, data.Cluster) {
		return
	}

	if data.Space == nil {
		response.FailReturn(c, errcode.InvalidBodyFormat)
		return
	}

	ns := data.Space.Namespace()
	if ns == nil {
		response.FailReturn(c, errcode.InvalidBodyFormat)
		return
	}

	// create namespace directly
	err = cli.Direct().Create(ctx, ns)
	if err != nil {
		response.FailReturn(c, errcode.BadRequest(err))
		return
	}

	rollback := func() {
		err := cli.Direct().Delete(ctx, ns)
		if err != nil {
			clog.Error(err.Error())
		}
	}

	const (
		retryCount    = 20
		retryInterval = 100 * time.Millisecond
	)

	_, clusterRoles, err := h.Interface.RolesFor(&userinfo.DefaultInfo{Name: username}, "")
	if err != nil {
		rollback()
		response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest, err.Error()))
		return
	}

	// platform level clusterRole does not need wait rbac spread
	toWait := true
	for _, r := range clusterRoles {
		if v, ok := r.GetLabels()[constants.RoleLabel]; ok {
			if v == "platform" {
				toWait = false
			}
		}
	}

	// wait for rbac resources spread
	count := 0
	for toWait {
		if count == retryCount {
			clog.Warn("the rolebindings did not reach namespace %s within %v retries", data.Space.Name, retryCount)
			break
		}

		list := &rbacv1.RoleBindingList{}
		err = cli.Direct().List(ctx, list, &client.ListOptions{Namespace: data.Space.Name})
		if err != nil {
			rollback()
			response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest, err.Error()))
			return
		}
		if len(list.Items) > 0 {
			break
		}
		count++
		time.Sleep(retryInterval)
	}

	// The quota is optional on both paths, because onboarding lets an administrator
	// adopt a namespace without one and the console sends one payload shape for
	// both. A space created this way leaves the tenant's accounting unaware of it
	// just as an onboarded one does, and the inventory reports both the same way.
	if data.ResourceQuota != nil {
		// The space's quota is created on the member, and the member's resourcequota webhook
		// checks the tenant's per-cluster quota on the pivot before it lets it through. The
		// console sends a space's quota and never its tenant's, so a tenant created before
		// the clusters it runs on has no parent there and no space can be created on them.
		if err = ensureTenantQuota(ctx, h.Direct(), data.Cluster, data.Space.Labels[constants.TenantLabel], data.ResourceQuota.Spec.Hard); err != nil {
			rollback()
			response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest, err.Error()))
			return
		}

		// final action failed would rollback whole action
		err = cli.Direct().Create(ctx, data.ResourceQuota)
		if err != nil {
			rollback()
			response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest, err.Error()))
			return
		}

		clog.Debug("user %v create ns %v and resourceQuota %v in cluster %v success",
			username, data.Space.Name, data.ResourceQuota.Name, data.Cluster)
	} else {
		clog.Debug("user %v create ns %v without a resourceQuota in cluster %v success",
			username, data.Space.Name, data.Cluster)
	}

	response.SuccessJsonReturn(c, "success")
}

// ensureTenantQuota makes sure the tenant holds its per-cluster CubeResourceQuota on the
// pivot before a space's quota is created on the member.
//
// The member's resourcequota webhook looks that parent up by name (<cluster>.<tenant>)
// and refuses the space when it is missing, but nothing creates it: the console sends a
// space's quota and never its tenant's, and a member's own copy is an orphan the sync
// manager collects because the pivot is the source of truth. A tenant created before the
// clusters it runs on therefore has no parent, and no space can be created on them.
//
// The parent gets the space's own hard limits, because the webhook also refuses a resource
// the parent does not list: a parent with no limits would turn "not found" into "can not
// set a resource that parent quota hard not had", which is a worse message and still a
// refusal. The first space therefore sets the tenant's allowance on that cluster, and an
// operator narrows or widens it afterwards; an existing quota is left exactly as it is.
func ensureTenantQuota(ctx context.Context, c client.Client, cluster, tenant string, hard v1.ResourceList) error {
	if tenant == "" {
		return nil
	}

	name := fmt.Sprintf("%v.%v", cluster, tenant)
	existing := &quotav1.CubeResourceQuota{}
	err := c.Get(ctx, types.NamespacedName{Name: name}, existing)
	if err == nil {
		return nil
	}
	if !errors.IsNotFound(err) {
		return err
	}

	quotaObj := &quotav1.CubeResourceQuota{
		ObjectMeta: metav1.ObjectMeta{
			Name: name,
			Labels: map[string]string{
				constants.CubeQuotaLabel: name,
				constants.ClusterLabel:   cluster,
				constants.TenantLabel:    tenant,
			},
		},
		Spec: quotav1.CubeResourceQuotaSpec{
			Target: quotav1.TargetObj{Name: tenant, Kind: quotav1.TenantObj},
			Hard:   hard,
		},
	}

	err = c.Create(ctx, quotaObj)
	if err != nil && !errors.IsAlreadyExists(err) {
		return err
	}

	clog.Info("created the tenant quota %v for tenant %v on cluster %v with the space's limits", name, tenant, cluster)
	return nil
}

// onboardNamespace takes a namespace the platform does not own under
// management: it labels it as a space of the project the request names and gives
// it the ResourceQuota the console expects a space to have.
//
// The quota is optional. Adopting a namespace is a permission and accounting
// decision; the quota is how the platform bounds what runs in it, and an
// administrator may deliberately not want one — a namespace holding something
// the platform does not schedule, or one whose limits are managed elsewhere.
// Refusing that would leave the namespace either unmanaged or managed and
// over-quota, and the console offers no third state. When the body carries no
// resourceQuota the namespace is labelled and nothing else, and both the console
// and this API report the space as one without a quota from then on.
//
// The body is createNsAndQuota's, because the console builds one payload shape
// for both: the namespace to adopt is named where a created one would be, and
// the tenant and project are its labels. What differs is that the namespace is
// already there and holds whatever it holds, so nothing is rolled back here —
// see the quota step.
//
// @Summary onboard an unmanaged namespace as a space
// @Description label an existing unmanaged namespace as a space of a project and, when the body carries one, create its resourceQuota
// @Tags cluster
// @Param nsAndQuota body nsAndQuota true "namespace and quota data"
// @Success 200 {string} string "success"
// @Failure 400 {object} errcode.ErrorInfo
// @Failure 500 {object} errcode.ErrorInfo
// @Router /api/v1/cube/clusters/nsquota/onboard  [post]
func (h *handler) onboardNamespace(c *gin.Context) {
	data := &nsAndQuota{}
	err := c.ShouldBindJSON(data)
	if err != nil {
		response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest, err.Error()))
		return
	}

	ctx := c.Request.Context()
	username := c.GetString(constants.UserName)

	if rejectNamespaceGrainSpace(c, data.Cluster) {
		return
	}

	// Onboarding hands the namespace and everything already in it to the
	// project's members. Creating a space only hands out a new one, which is why
	// that path has no gate; this one changes who can reach data that exists, so
	// it is a platform administrator's decision.
	user := &userv1.User{}
	err = h.Cache().Get(ctx, types.NamespacedName{Name: username}, user)
	if err != nil {
		response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest, err.Error()))
		return
	}
	if !userv1.IsPlatformAdmin(user) {
		// The refusal names the rule rather than saying "Forbidden.": the console
		// shows the server's sentence, and somebody who reached this dialog has
		// to be told both which permission is missing and what they can do
		// instead. Creating a space stays available to them; adopting one does
		// not, because it hands existing data to a project's members.
		response.FailReturn(c, errcode.CustomReturn(http.StatusForbidden,
			"onboarding an existing namespace needs platform administrator rights, because it hands the namespace and everything already in it to the project's members. Ask a platform administrator, or create a new space instead"))
		return
	}

	if data.Space == nil {
		response.FailReturn(c, errcode.InvalidBodyFormat)
		return
	}

	labels, ok := data.Space.OwnershipLabels()
	if !ok {
		response.FailReturn(c, errcode.InvalidBodyFormat)
		return
	}
	tenant := data.Space.Labels[constants.TenantLabel]
	project := data.Space.Labels[constants.ProjectLabel]

	cli := clients.Interface().Kubernetes(data.Cluster)
	if cli == nil {
		response.FailReturn(c, errcode.ClusterNotFoundError(data.Cluster))
		return
	}

	ns := &v1.Namespace{}
	err = cli.Direct().Get(ctx, types.NamespacedName{Name: data.Space.Name}, ns)
	if err != nil {
		if errors.IsNotFound(err) {
			response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest, "namespace %v does not exist in cluster %v", data.Space.Name, data.Cluster))
			return
		}
		response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest, err.Error()))
		return
	}

	if err = onboardable(ns, tenant, project); err != nil {
		response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest, "namespace %v cannot be onboarded: %v", ns.Name, err))
		return
	}

	// The target has to exist before the labels are written. An owner label
	// naming a project that is not there would leave the namespace managed by
	// nothing, which is worse than leaving it unmanaged and visible as such.
	projectCR := &tenantv1.Project{}
	err = h.Cache().Get(ctx, types.NamespacedName{Name: project}, projectCR)
	if err != nil {
		if errors.IsNotFound(err) {
			response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest, "project %v does not exist", project))
			return
		}
		response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest, err.Error()))
		return
	}

	// The project says which tenant it sits in, and that is the tenant a space of
	// it belongs to. Writing the tenant the request asks for instead would put
	// the namespace in one tenant while its project belongs to another, and a
	// tenant-scoped reader resolves a namespace through this key.
	if projectTenant := projectCR.Labels[constants.TenantLabel]; projectTenant != tenant {
		response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest, "project %v belongs to tenant %v, not %v", project, projectTenant, tenant))
		return
	}

	tenantCR := &tenantv1.Tenant{}
	err = h.Cache().Get(ctx, types.NamespacedName{Name: tenant}, tenantCR)
	if err != nil {
		if errors.IsNotFound(err) {
			response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest, "tenant %v does not exist", tenant))
			return
		}
		response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest, err.Error()))
		return
	}

	if data.ResourceQuota != nil {
		// The quota has to land in the namespace being onboarded, whatever the body
		// says: a quota in another namespace would leave this one unadmitted and
		// create a quota where nobody asked for one.
		if data.ResourceQuota.Name == "" || data.ResourceQuota.Namespace != ns.Name {
			response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest, "the resourceQuota must be named and created in namespace %v", ns.Name))
			return
		}

		// Everything that can be known before the namespace changes is known here, so
		// that the two writes that follow are the only things left to fail. A quota
		// already under the name this space is supposed to use means a previous
		// attempt got this far; the namespace is still unmanaged, so the leftover can
		// be looked at and removed before trying again.
		leftover := &v1.ResourceQuota{}
		err = cli.Direct().Get(ctx, types.NamespacedName{Namespace: ns.Name, Name: data.ResourceQuota.Name}, leftover)
		if err == nil {
			response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest,
				"namespace %v already holds a resourceQuota named %v", ns.Name, data.ResourceQuota.Name))
			return
		}
		if !errors.IsNotFound(err) {
			response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest, err.Error()))
			return
		}
	}

	// The labels are the commit point: every reader of a namespace's tenancy goes
	// through them, and from here on the namespace is a space of the project —
	// its members reach it, the quota webhook admits it under the project's
	// chain, and deleting the project deletes it.
	//
	// They are written before the quota because the webhook selects on the owner
	// label: a quota created first would be admitted without ever being checked
	// against the project's quota chain, which is the check that keeps a space
	// from being given more than its project has.
	patch := client.MergeFrom(ns.DeepCopy())
	if ns.Labels == nil {
		ns.Labels = make(map[string]string)
	}
	for k, v := range labels {
		ns.Labels[k] = v
	}
	err = cli.Direct().Patch(ctx, ns, patch)
	if err != nil {
		response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest, err.Error()))
		return
	}

	if data.ResourceQuota != nil {
		err = cli.Direct().Create(ctx, data.ResourceQuota)
		if err != nil {
			// There is no rollback: the namespace is managed from here on, and undoing
			// that by deleting it would take everything it holds with it. The failure
			// is reported as the state it leaves behind, so an administrator can see
			// that the space exists without its quota rather than that nothing
			// happened.
			response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest,
				"namespace %v is now managed by project %v, but its resourceQuota was not created: %v", ns.Name, project, err))
			return
		}
	}

	clog.Info("user %v onboarded namespace %v into project %v of tenant %v in cluster %v",
		username, ns.Name, project, tenant, data.Cluster)

	response.SuccessJsonReturn(c, "success")
}

// offboardNamespace releases a space from the project that owns it.
//
// It is the inverse of onboarding, and it exists because onboarding is
// reachable from the console: an administrator who can adopt a namespace has to
// be able to put it back, or the only way out of a mistaken adoption is to
// delete the namespace and everything it holds.
//
// What a release has to undo is measured by what onboarding wrote: the ownership
// labels every reader of a namespace's tenancy consults, the tenant and project
// labels that select a tenant's whole subtree, the RoleBindings warden spread
// for the project's members — which are not re-derived when the labels disappear
// because the namespace predicate stops matching — and the space's ResourceQuota,
// whose deletion drops it from the parent CubeResourceQuota's accounting through
// the warden finalizer.
//
// Everything the namespace holds is kept. A release changes who may reach it,
// not what is in it, which is what onboarding promised in reverse.
//
// The order inside the release is the reverse of onboarding's. The propagated
// bindings and the quota go before the labels, because the labels are the commit
// point: a failure before they are removed leaves a space that is still managed,
// whose members the next reconcile restores, rather than a namespace nobody owns
// that the old project can still reach.
//
// @Summary release an onboarded space from its project
// @Description remove a space's ownership labels, the bindings spread into it and its resourceQuota, leaving its contents in place
// @Tags cluster
// @Param namespace body nsAndQuota true "namespace data"
// @Success 200 {string} string "success"
// @Failure 400 {object} errcode.ErrorInfo
// @Failure 500 {object} errcode.ErrorInfo
// @Router /api/v1/cube/clusters/nsquota/offboard  [post]
func (h *handler) offboardNamespace(c *gin.Context) {
	data := &offboardNamespaceBody{}
	if err := c.ShouldBindJSON(data); err != nil {
		response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest, err.Error()))
		return
	}

	ctx := c.Request.Context()
	username := c.GetString(constants.UserName)

	// Releasing a space changes who can reach data that already exists, so it is
	// the same decision as onboarding and reaches the same audience.
	user := &userv1.User{}
	if err := h.Cache().Get(ctx, types.NamespacedName{Name: username}, user); err != nil {
		response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest, err.Error()))
		return
	}
	if !userv1.IsPlatformAdmin(user) {
		// The same sentence-shaped refusal as onboarding, inverted: a release
		// takes the project's reach away from data that stays where it is, so it
		// is a platform administrator's decision for the same reason.
		response.FailReturn(c, errcode.CustomReturn(http.StatusForbidden,
			"releasing a space from its project needs platform administrator rights, because it changes who may reach the namespace and what it holds. Ask a platform administrator"))
		return
	}

	if data.Space == nil || data.Space.Name == "" {
		response.FailReturn(c, errcode.InvalidBodyFormat)
		return
	}

	if rejectNamespaceGrainSpace(c, data.Cluster) {
		return
	}

	cli := clients.Interface().Kubernetes(data.Cluster)
	if cli == nil {
		response.FailReturn(c, errcode.ClusterNotFoundError(data.Cluster))
		return
	}

	ns := &v1.Namespace{}
	err := cli.Direct().Get(ctx, types.NamespacedName{Name: data.Space.Name}, ns)
	if err != nil {
		if errors.IsNotFound(err) {
			response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest,
				"namespace %v does not exist in cluster %v", data.Space.Name, data.Cluster))
			return
		}
		response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest, err.Error()))
		return
	}

	if err = offboardable(ns); err != nil {
		response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest,
			"namespace %v cannot be released: %v", ns.Name, err))
		return
	}

	tenant := ns.Labels[ownership.TenantKey]
	project := ns.Labels[constants.ProjectLabel]

	// The bindings go first. The labels are the commit point: once they are gone
	// the namespace is unmanaged, and every reader that used to resolve it
	// through them stops. A failure before that point leaves a managed space whose
	// members are momentarily without access, which the next reconcile restores;
	// a failure after it would leave a namespace nobody owns and the old project
	// still reaches.
	if err = removePropagatedBindings(ctx, cli, ns.Name); err != nil {
		response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest,
			"the role bindings spread into namespace %v could not be removed: %v", ns.Name, err))
		return
	}

	// The quota is torn down before the labels for the same reason onboarding
	// creates it after them: the webhook selects on the owner label, so a quota
	// deleted while the namespace is still owned is admitted under its project's
	// chain, and one deleted afterwards would report to a parent it no longer
	// belongs to.
	quotaName := releasedSpaceQuotaName(data.Cluster, ns.Labels, ns.Name)
	quota := &v1.ResourceQuota{}
	err = cli.Direct().Get(ctx, types.NamespacedName{Namespace: ns.Name, Name: quotaName}, quota)
	if err != nil && !errors.IsNotFound(err) {
		response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest, err.Error()))
		return
	}
	if err == nil {
		if err = cli.Direct().Delete(ctx, quota); err != nil && !errors.IsNotFound(err) {
			response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest,
				"the resourceQuota of namespace %v could not be removed: %v", ns.Name, err))
			return
		}
	}

	patch := client.MergeFrom(ns.DeepCopy())
	for key := range releasableLabels(ns.Labels) {
		delete(ns.Labels, key)
	}
	if err = cli.Direct().Patch(ctx, ns, patch); err != nil {
		response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest, err.Error()))
		return
	}

	clog.Info("user %v released namespace %v from project %v of tenant %v in cluster %v",
		username, ns.Name, project, tenant, data.Cluster)

	response.SuccessJsonReturn(c, "success")
}

// offboardNamespaceBody is the release request: the cluster and the space.
//
// The space is spelled with the same struct the console sends for onboarding,
// so one payload shape covers both directions and a namespace is named the same
// way going out as it came in. Only its name is read — the tenant and project
// a release needs come from the namespace itself, because a request that
// disagreed with the labels would be releasing something other than what it
// names.
type offboardNamespaceBody struct {
	Cluster string                   `json:"cluster"`
	Space   *transition.SpaceRequest `json:"space"`
}

// removePropagatedBindings deletes the RoleBindings warden spread into a
// namespace for its tenant's and project's members.
//
// They are read from the API server rather than the cache: a release is a
// one-off action on one namespace, and the cache holds every binding in the
// cluster. The selector narrows it to the namespaces that carry the marker
// anyway, and the second check is what makes the deletion safe — a binding a
// person wrote is not the platform's to remove.
func removePropagatedBindings(ctx context.Context, cli mgrclient.Client, namespace string) error {
	bindings := &rbacv1.RoleBindingList{}
	err := cli.Direct().List(ctx, bindings, client.InNamespace(namespace))
	if err != nil {
		return err
	}

	for i := range bindings.Items {
		binding := &bindings.Items[i]
		if !isPropagatedBinding(binding) {
			continue
		}
		if err = cli.Direct().Delete(ctx, binding); err != nil && !errors.IsNotFound(err) {
			return err
		}
	}

	return nil
}

type getCubeResourceQuotaResp struct {
	Total int                     `json:"total"`
	Items []cubeResourceQuotaData `json:"items"`
}

type cubeResourceQuotaData struct {
	ClusterName       string                     `json:"clusterName"`
	ClusterIdentity   string                     `json:"clusterIdentity"`
	Tenant            string                     `json:"tenant"`
	TenantName        string                     `json:"tenantName"`
	CubeResourceQuota *quotav1.CubeResourceQuota `json:"cubeResourceQuota"`
	ExclusiveNodeHard map[string]v1.ResourceList `json:"exclusiveNodeHard"`
	ClusterState      *clusterv1.ClusterState    `json:"clusterState"`
}

func (h *handler) getCubeResourceQuota(c *gin.Context) {
	ts := c.Query("tenants")
	cs := c.Query("clusters")
	userName := c.Query("user")
	ctx := c.Request.Context()

	tenants, clusters := strings.Split(ts, ";"), strings.Split(cs, ";")

	if len(userName) == 0 {
		userName = c.GetString(constants.UserName)
	}

	if len(cs) == 0 {
		clusters = multicluster.Interface().ListClustersNameByType(multicluster.AllCluster)
	}
	// Namespace-grain members hold no tenant/project quotas and their credential
	// cannot list cluster-wide, so they are not part of this aggregation.
	clusters = filterNamespaceGrainClusters(clusters)

	if len(ts) == 0 {
		tenants = nil
	}

	visibleTenants, visibleTenantsCr, err := getVisibleTenants(ctx, h.Client, userName, tenants)
	if err != nil {
		response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest, err.Error()))
		return
	}

	res, err := listCubeResourceQuota(ctx, h.Client, visibleTenants, visibleTenantsCr, clusters)
	if err != nil {
		response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest, err.Error()))
		return
	}

	res = sortCubeResourceQuotas(res)

	response.SuccessReturn(c, getCubeResourceQuotaResp{Total: len(res), Items: res})
}
