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


## 告警渠道试发

系统默认拒绝所有试发。平台管理员先按[部署示例](alert-channel-test.md)核对接收人、集群、命名空间、配置和凭据的 UID 与版本、出口地址及操作人，再配置 `kubecube.alertTestApprovals` 并完成滚动发布。每条策略只批准一位接收人下的一条渠道，序号按渠道类型从 1 开始。配置、凭据版本或出口地址变更后需重新核准。

在告警策略组或全局告警配置列表点「渠道试发」，选择渠道和通知类型，输入配置名称，点「确认试发」。恢复试发需同时开启渠道的恢复通知和策略的 `allowRecovery`。同一渠道同类通知间隔至少一分钟。服务已受理或回执不明时，先向接收人核实。编辑器内的「预检此渠道」只校验配置。
