# KubeCube

[Offline command-line and API v1 quick start](docs/operations.md) · [Postman collection](docs/api-v1.postman_collection.json)

[![License](https://img.shields.io/badge/license-MITC-blue.svg)](https://github.com/kubecube-io/KubeCube/blob/main/LICENSE)  [![build](https://img.shields.io/github/workflow/status/kubecube-io/kubecube/Go)](https://github.com/kubecube-io/KubeCube/actions/workflows/build.yml)  [![Certified Kubernetes](https://img.shields.io/badge/Certified%20Kubernetes-yes-brightgreen)](https://landscape.cncf.io/card-mode?category=certified-kubernetes-distribution&grouping=category&selected=kube-cube)



![logo](./docs/logo.png)

> English | [中文文档](./docs/README-zh_CN.md)

KubeCube is an open source enterprise-level container platform that provides enterprises with visualized management of Kubernetes resources and unified multi-cluster-multi-tenant management functions. KubeCube can simplify application deployment, manage application life cycles and provide rich monitoring and log auditing functions, helping companies quickly build a powerful and feature-rich container cloud platform.

![dashboard](./docs/dashboard.png)

## Features

- **Out of the box**
  - The learning curve is gentle, integrating functions such as unified authentication, multi-cluster management, monitoring, logs, and alarms to release productivity
  - Operation friendly, providing visual management and unified operation of Kubernetes resources, with comprehensive self-monitoring capabilities
  - Quick deployment, providing [All in One](https://www.kubecube.io/docs/quick-start/installation/) Minimized deployment mode and providing High Availability Deployment for production

- **Multi-tenant**
  
  - Provide multi-level models of tenants, projects, and spaces to meet the needs of enterprise resource isolation and software project management
  - Based on the multi-tenant model, provide permissions control, resource sharing/isolation and other capabilities
  
- **Unified [Multi Kubernetes Cluster Management](https://www.kubecube.io/docs/user-guide/administration/k8s-cluster/multi-k8s-cluster-mgr/)**
  - Provides a central management panel for multiple Kubernetes clusters and supports cluster import
  - Provide unified identity authentication and expand Kubernetes native RBAC capabilities in multiple Kubernetes clusters [Access Control](https://www.kubecube.io/docs/user-guide/administration/role/)
  - Quickly manage cluster resources through WebConsole and CloudShell

- **Cluster autonomy**
  - When the KubeCube service is down for maintenance, each business cluster can service well, still support access control, and transparent to business Pods

- **[Hot Plug](https://www.kubecube.io/docs/installation-guide/enable-plugins/)**
  - Provide minimal installation, users can switch functions at any time according to their needs
  - There is not need to restart the KubeCube service, while switching the function.

- **Multi-access**
  - Support [Open API](https://www.kubecube.io/docs/developer-guide/openapi-guide/): It is convenient to connect to users’ existing systems
  - Compatible with Kubernetes native API: seamlessly compatible with existing Kubernetes tool chains, such as kubectl
- **No vendor lock-in**
  - Any standard Kubernetes cluster can be imported to better support multi-cloud and hybrid-cloud

- **AI session surface**

  - An MCP endpoint in front of a read, propose and human-authorized modification surface: a session asks for scope it does not hold, a person approves, and the approval becomes an authorization. A sandbox session can also submit one typed, content-bound modification request: normally the session owner consents, target authorities approve, and the final approval performs the single member write as that same person; a session owner can pre-approve selected group members and tools in the policy embedded in that session (`spec.modificationApproval`), which may be configured at creation, replaced or cleared, or copied by cloning or rebuilding, in which case a matching request executes once as the owner with live membership and RBAC checks. See [the agent surface](./docs/mcp.md) for what a session can do, how a decision is made, and which parts of the surface are deliberately absent.

- **Others**

  - [Operation Audit](https://www.kubecube.io/docs/user-guide/administration/audit/)
  - Abundant observability functions

  

## What it does

- **Helping enterprise build the container platform**

  Simplify the learning curve, help companies complete the construction of container platforms at a relatively low cost, realize the needs of rapid application deployment, and assist companies in promoting applications to the cloud.

- **Resource isolation, quota, and RBAC**

  Multi-tenant management provides three levels of resource isolation, quota management, and RBAC for tenants, projects, and spaces, fully adapting to the resource and RBAC requirements of enterprise-level private cloud construction.

- **Cluster horizontal expansion**

  A unified container cloud management platform can manage multiple business Kubernetes clusters, and there is no upper limit on the number. It can not only solve the limitation of the size of a single Kubernetes cluster by adding a new Kubernetes cluster through horizontal expansion, but also meet the requirements of different business lines to monopolize the cluster.

- **Rich observability**

  Supports monitoring alarms and log collection in the cluster dimension and application dimension, provides a rich workload monitoring indicator interface and a cluster dimension monitoring interface, and provides flexible log query capabilities.

## Architecture

The management cluster runs the cube control plane. Warden runs in the management cluster and every member cluster and reports heartbeats to cube. The console uses cube to reach the target Kubernetes API. External agents connect through MCP, and cube checks each call against the session, tool permissions and target resource.

For a tenant or project MCP session, start with `describe_session` to find the selected cluster and namespaces. This view requires `list_permissions`, which also reports the read baseline alongside explicit grants. Choose a returned namespace for `list_resources`. An authorized query with no matches returns an empty list. A scope or permission refusal returns HTTP 403 from cube and an MCP tool error.

With the Kubernetes capability and the corresponding read tools selected, a read-only session can list and get basic Pod, Service and Deployment metadata within its selection. The cluster must support reads as the session owner. The owner's current Kubernetes permissions and target policies still apply. Full manifests, events and logs require additional authorization.

[![KubeCube control plane, Warden instances, agent services and network management](./docs/architecture.png)](./docs/architecture.png)

Open a detailed diagram from the table below. The labels are in Chinese. Green arrows indicate success or acceptance, red arrows indicate errors or required action, and dashed amber boxes mark planned capabilities.

| Diagram | Components in the overview | Request and response flow |
|---|---|---|
| [Multi-version cluster governance](./docs/cluster-governance.png) | Warden, cube cluster proxy | Follow heartbeat updates to cluster status and trace a resource request through version selection to a result, an unsupported version error or an access denial. |
| [Agent approvals and MCP access](./docs/agent-governance.png) | kubecube-mcp, cube, approval centre | When prompted, the client can request access, check the decision and retry after approval. Change proposals also require sandbox validation and human review; modification requests are either approved by the session owner and target authorities and executed once as the final approver, or pre-approved by the policy embedded in that session for a group member and tool and executed once as that owner (clones and same-name rebuilds can inherit the policy). |
| [AI environments and tool access](./docs/agent-runtime.png) | agentenv, LLM Proxy, environment MCP Gateway | The console or CI checks build and deployment status by run ID. Model responses and tool results return to the original caller. |
| [Network management](./docs/network-management.png) | Network plugin, netmgmt, cube cluster proxy | Application teams diagnose connectivity with read-only access. Operators preview and confirm policy changes. The service rechecks each write and requests a new preview on conflict. |

Two of these components are not installed by default: network management and the AI environment runtime are gated by `global.componentsEnable.netmgmt` and `global.componentsEnable.agentenv`.

## Quick Start

1、[Environment Requirements](https://www.kubecube.io/docs/installation-guide/requirement/)

2、[All In One](https://www.kubecube.io/docs/quick-start/installation/)

3、[Quick Experience](https://www.kubecube.io/docs/quick-start/quick-experience/)

The chart and the installer are documented in their own repositories: [kubecube-chart](https://github.com/kubecube-io/kubecube-chart) for the values that decide what an install contains, and [kubecube-installer](https://github.com/kubecube-io/kubecube-installer) for the all-in-one and offline paths.

## For Developers

[Contribution](https://www.kubecube.io/docs/developer-guide/contributing/) · [CONTRIBUTING.md](./CONTRIBUTING.md)

## Feedback & Contact

Contact us by wechat

<img src="./docs/kubecube-wechat.png" alt="kubecube-wechat" width="20%" height="20%" />

## License

```
MITC License

Copyright (c) 2021 KubeCube Authors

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
```
