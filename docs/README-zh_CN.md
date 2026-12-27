# KubeCube

[命令行与 API v1 离线起步](operations-zh_CN.md) · [Postman 请求集合](api-v1.postman_collection.json)
[![License](https://img.shields.io/badge/license-MITC-blue.svg)](https://github.com/kubecube-io/kubecube/blob/main/LICENSE)

![logo](./logo.png)

> [English](../README.md) | 中文文档

KubeCube 是一个开源的企业级容器平台，为企业提供 Kubernetes 资源可视化管理以及统一的多集群多租户管理功能。KubeCube 可以简化应用部署、管理应用的生命周期和提供丰富的监控界面和日志审计功能，帮助企业快速构建一个强大和功能丰富的容器云管理平台。

![dashboard](./dashboard.png)

## 核心能力

- **开箱即用**
  - 学习曲线平缓，集成统一认证鉴权、多集群管理、监控、日志、告警等功能，释放生产力
  - 运维友好，提供 Kubernetes 资源可视化管理和统一运维，具备全面的自监控能力
  - 快速部署，提供一键式 [All in One](https://www.kubecube.io/docs/quick-start/installation/) 最小化部署模式，提供生产级[高可用部署](https://www.kubecube.io/docs/installation-guide/install-on-multi-node/)
- **[多租户管理](https://www.kubecube.io/docs/user-guide/administration/tenant/)**
  - 提供租户、项目、空间多级模型，以满足企业内资源隔离和软件项目管理需求
  - 基于多租户模型，提供权限控制、资源共享/隔离等能力
- **统一的[多 Kubernetes 集群管理](https://www.kubecube.io/docs/user-guide/administration/k8s-cluster/multi-k8s-cluster-mgr/)**
  - 提供多 Kubernetes 集群的中央管理面板，支持集群导入
  - 在多 Kubernetes 集群中提供统一的身份认证和拓展 Kubernetes 原生 RBAC 能力实现[访问控制](https://www.kubecube.io/docs/user-guide/administration/role/)
  - 通过 WebConsole、CloudShell 快速管理集群资源
- **集群自治**
  - 当 KubeCube 管理集群停机维护时，各业务集群可保持自治，保持正常的访问控制，业务 Pod 无感知
- **功能[热插拔](https://www.kubecube.io/docs/installation-guide/enable-plugins/)**
  - 提供最小化安装，用户可以根据需求随时开关功能
  - 可热插拔，无需重启服务
- **多种接入方式**
  - 支持 [Open API](https://www.kubecube.io/docs/developer-guide/openapi-guide/)：方便对接用户现有系统
  - 兼容 Kubernetes 原生 API：无缝兼容现有 Kubernetes 工具链，如 kubectl
- **无供应商锁定**
  - 可导入任意标准 Kubernetes 集群，更好的支持多云/混合云
- **智能体会话面**
  - MCP 端点背后是一套"只读、提案与人工授权的修改"接口：会话申请自己没有的权限，由人审批，审批结果落成授权。沙箱会话还可以提交一项带类型、内容绑定的修改申请：默认先由会话所有者同意，再由目标范围的审批人批准，最终审批人以本人身份完成这一次成员集群写入；会话所有者也可以在该会话内嵌的策略（`spec.modificationApproval`）中为选定的已声明组员和工具预置默认审批，策略可在创建时配置、随时替换或清除，并可随克隆或重建复制，命中后由所有者身份执行一次，并实时校验成员资格与 RBAC。会话能做什么、判定如何做出、哪些部分是有意不做的，见[智能体面说明](./mcp.md)。
- **其他功能**
  - [操作审计](https://www.kubecube.io/docs/user-guide/administration/audit/)
  - 丰富的可观测性功能

## 解决什么问题

- **帮助企业上云**

  简化学习曲线，帮助企业以较小的成本完成容器云平台搭建，实现应用快速上云需求，辅助企业推动应用上云。

- **资源隔离、配额和权限管理**

  多租户管理提供租户、项目和空间三个层级的资源隔离、配额管理和权限控制，完全适配企业级私有云建设的资源和权限管控需求。

- **集群规模无限制**

  统一的容器云管理平台，可以管理多个业务 Kubernetes 集群，数量不设上限。既能通过横向扩容新增 Kubernetes 集群的方式解决单个 Kubernetes 集群规模的限制，又可以满足不同业务条线要求独占集群的需求。

- **丰富的可观测性**

  支持集群维度和应用维度的监控告警和日志采集，提供丰富的工作负载监控指标界面和集群维度的监控界面，提供灵活的日志查询能力。

## 产品架构

主集群运行 `cube` 控制面。主集群和每个成员集群都部署 Warden，向控制面上报心跳。控制台通过 cube 访问目标集群的 Kubernetes API。外部智能体通过 MCP 接入，cube 按会话、工具和目标资源检查权限。

租户或项目级 MCP 会话可先调用 `describe_session`，查看目标集群和范围内的命名空间。该工具沿用 `list_permissions` 权限，后者会同时列出基础读取范围和显式授权。调用 `list_resources` 时请选择返回的命名空间。有权查询但没有匹配对象时，结果为空列表。查询越界或权限不足时，cube 返回 HTTP 403，MCP 会说明拒绝原因。

只读会话启用 Kubernetes 能力并选中相应读取工具后，可以在所选范围内列出或查看 Pod、Service 和 Deployment 的基础元数据。集群需支持以会话所有者身份读取，并继续校验该用户当前的 Kubernetes 权限和目标资源策略。完整清单、事件和日志需要额外授权。

[![KubeCube 平台总览，展示控制面、各集群 Warden 与智能体及网络服务的调用关系](./architecture.png)](./architecture.png)

从下表打开专题图。绿色箭头表示成功或已受理，红色箭头表示失败或需要处理。琥珀色虚线框标出规划中的能力。

| 专题图 | 总览中的组件 | 关键流程 |
|---|---|---|
| [多版本集群治理](./cluster-governance.png) | Warden、cube 集群代理 | 跟踪心跳如何更新集群状态，以及跨版本请求如何返回资源、版本错误或权限拒绝。 |
| [智能体申请中心与 MCP 门禁](./agent-governance.png) | kubecube-mcp、cube、申请中心 | 客户端收到权限提示后可显式申请授权，查询审批回执并在获批后重试。变更提案还需经过沙箱验证和人工评审；修改申请要么由会话所有者与目标范围审批人批准、再由最终审批人以本人身份执行一次，要么命中该会话内嵌策略对已声明组员与工具的默认审批、由所有者本人执行一次（克隆与同名重建可继承该策略）。 |
| [AI 环境运行与工具接入](./agent-runtime.png) | agentenv、LLM Proxy、环境 MCP Gateway | 控制台或 CI 按运行 ID 查询构建和部署状态。模型响应和工具结果分别返回原调用方。 |
| [网络管理](./network-management.png) | 网络插件、netmgmt、cube 集群代理 | 业务人员只读排查连通性，运维人员预览策略影响并确认提交。服务端复核后写入，发生冲突时返回重新预览提示。 |

网络管理和 AI 环境运行这两个组件默认不安装，分别由 `global.componentsEnable.netmgmt` 与 `global.componentsEnable.agentenv` 打开。

## 快速入门

1、[部署环境要求](https://www.kubecube.io/docs/installation-guide/requirement/)

2、[All In One 部署](https://www.kubecube.io/docs/quick-start/installation/)

3、[快速体验](https://www.kubecube.io/docs/quick-start/quick-experience/)

Helm chart 与安装器在各自仓库维护：[kubecube-chart](https://github.com/kubecube-io/kubecube-chart) 说明决定一次安装包含哪些组件的 values，[kubecube-installer](https://github.com/kubecube-io/kubecube-installer) 说明一键安装与离线安装。

## 参与开发

[贡献](https://www.kubecube.io/docs/developer-guide/contributing/) · [CONTRIBUTING.md](../CONTRIBUTING.md)

## 讨论与反馈

欢迎加入微信群交流。

<img src="./kubecube-wechat.png" alt="kubecube-wechat" width="20%" height="20%" />


## 开源协议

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
