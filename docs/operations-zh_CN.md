# KubeCube API v1 离线起步

本页对应当前仓库的 Cube 管理端和 Warden 成员端。先运行 `cube --version` 和 `warden --version`，同时记录构建提交。两者的 `--help` 可离线查看。开发环境使用 `make help` 查看任务，`make test` 只执行指定的本地单测。集成测试需要另备 envtest 二进制和隔离的测试集群。

## 启动与核对

使用独立开发集群，准备 kubeconfig、CRD、`deploy/tls/tls.crt` 与 `deploy/tls/tls.key`。`make run-cube` 需要相邻 Chart 仓库。`make run-warden` 用于管理端本地成员进程。两个命令都会运行控制器。

复制[配置示例](operations.md#pivot-and-member-startup)后使用 `cube --config-file ./kubecube.yaml`。`--use-config-file`、`-c` 和 `-C` 依次在 `/etc/kubecube` 和当前目录查找配置。文件中已设置的字段优先于命令行，其他字段保留启动参数或默认值。LDAP 需要服务器地址，外部认证的客户端证书与密钥须成对配置。凭据文件只授权给运行账号。

```sh
curl --fail http://127.0.0.1:7777/healthz
curl --fail --cacert "$CA_FILE" -H "Authorization: Bearer $TOKEN" \
  https://localhost:7443/api/v1/cube/clusters/capabilities
```

按证书域名调整主机地址。诊断端口只对受信任运维人员开放。GET `/log/level` 保存原值，PUT 同一路径可临时调级，核对后用原值恢复。Kubernetes 客户端日志由 `--klog-level` 独立控制。开启 `--enable-swag` 后可访问诊断端口上的 `/swagger/index.html`。

## 调用与恢复

导入 [Postman 集合](api-v1.postman_collection.json)，在本地私有环境设置变量。按需单独执行请求，整套运行会改变用户、授权和密钥。用户列表为 `GET /user`，创建为 `POST /user/`，请关闭自动重定向。批量导入使用模板和表单字段 `userInfoFile`。按 `failedMessageList` 标注的行号修复，仅重试失败行。

从 `/clusters/capabilities` 确认推送或注册模式。超时先查 `/clusters/info?cluster=...`。已有记录可在修复网络或权限后调用 retry，凭据错误需要单独更正。成员默认每 3 秒上报，管理端延迟 10 秒开始监听，之后每 20 秒检查。首次检查约在第 30 秒。命名空间模式只上报心跳和能力，不会运行集群控制器。解除空间纳管会保留空间及工作负载，移除归属标签、传播的绑定和空间配额。失败后先核对现存对象。

[完整调用顺序与对象表](operations.md#api-workflows)覆盖授权预查、绑定、撤销、资源版本、日志和 YAML 校验。`make crd-plan` 可预览上下文与实例数量。`install` 和 `uninstall` 是 CRD 操作，删除会清空对应的所有实例。备份后核对 `CONFIRM_CRDS`，按需执行。


## 工作空间 Helm 管理

配套升级 Cube、控制台和控制台代理。正式 Cube 镜像包含 Git 和 CA 证书。离线构建使用的
`BASE_IMAGE` 需要预装 Git 2.31 或更高版本及仓库信任的根证书。Cube 进程需要可写临时目录。
建议将出站访问限定在受信任的仓库和制品主机。

1. 平台管理员进入「平台治理 → Helm 治理」，添加 Git 的 HTTPS 克隆地址、包含
   `index.yaml` 的 HTTPS 仓库、`oci://registry.example.com/team/web` 形式的 OCI
   Chart 路径或不超过 950 KiB 的已审核 `.tgz`。离线包摘要格式为 `sha256:` 加 64 位十六进制数。
   测试、启用并授权给指定项目。授权绑定项目 UID，同名重建的项目需要重新授权。
2. 私有仓库引用 Cube 所在命名空间的只读凭据 Secret。添加标签
   `helm.kubecube.io/credential=true`，注解 `helm.kubecube.io/host` 填写与地址完全一致的主机名和可选端口。
   Secret 包含 `username` 和 `password` 两个字段，后者可按仓库要求使用只读令牌。不要在 URL 中填写凭据。
3. 进入「工作空间 → Helm 管理」并选择项目空间。访客需要列出 Pod 和 Deployment 的权限才能查看摘要。
   完整详情需要列出和读取 Secret 的权限。发布需要创建和更新 Secret、创建 Deployment 的权限，
   同时按实际资源及 Hook 逐项校验权限。卸载还需要删除 Secret 的权限。
   操作使用控制台用户在成员集群中的身份。按命名空间接入的集群只支持查看摘要。
4. 选择 Chart 版本或 Git 分支、标签、完整提交号。Git 中的 Chart 需要包含依赖。
   核对提交、目录、Values、制品摘要和影响范围。预览有效期 15 分钟。生产环境与所有卸载必须经过他人审批。
   管理员还可配置受保护空间和强制审批。平台管理员及具备 `app.kubecube.io` 下
   `changerequests/approvals` 更新权限的审批人可审核，批准后由有发布权限的用户单独执行。

工作空间请求使用 `/api/v1/cube/helm`，携带 `tenant`、`project`、`cluster` 和 `namespace`。
成员命名空间保存 Helm 修订。管控集群在 Cube 所在命名空间使用 `helm.kubecube.io/record` 类型的
Secret 持久化授权、审批、来源配置、待执行输入和变更历史。单条记录上限 980 KiB。
请按发布凭据等级限制读取并纳入备份。

超时后先按变更编号核对记录及成员集群修订。平台不会自动重试执行中的操作。
逐对象准入检查无法提前占用累计配额。执行失败时可能已产生部分变更，请查看事件，再预览回滚或卸载。
回滚使用已保存的 Helm 修订，无法恢复外部数据。撤权后禁止新装和升级。
更新配置优先使用已安装的 Chart。当 Helm 存储未保留子 Chart 时，需要原仓库仍可访问且授权有效，才能按锁定摘要还原依赖。

## 告警渠道试发

系统默认拒绝所有试发。平台管理员先按[部署示例](alert-channel-test.md)核对接收人、集群、命名空间、配置和凭据的 UID 与版本、出口地址及操作人，再配置 `kubecube.alertTestApprovals` 并完成滚动发布。每条策略只批准一位接收人下的一条渠道，序号按渠道类型从 1 开始。配置、凭据版本或出口地址变更后需重新核准。

在告警策略组或全局告警配置列表点「渠道试发」，选择渠道和通知类型，输入配置名称，点「确认试发」。恢复试发需同时开启渠道的恢复通知和策略的 `allowRecovery`。同一渠道同类通知间隔至少一分钟。服务已受理或回执不明时，先向接收人核实。编辑器内的「预检此渠道」只校验配置。
