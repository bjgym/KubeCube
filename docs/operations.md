# KubeCube API v1 and command-line quick start

This guide follows the binaries and handlers in this checkout. Check
`cube --version` and `warden --version` on the target host. Record the build
revision separately. The version string can be set at build time.

## Local checks

From the KubeCube directory with Go and the checked-in vendor tree:

```sh
go run -mod=vendor ./cmd/cube --help
go run -mod=vendor ./cmd/warden --help
make help
make test
bash hack/test-crds.sh
```

`make test` runs the named offline unit packages. Narrow them with
`UNIT_PACKAGES=./pkg/multicluster/scout`. Generation, formatting, lint
downloads and integration tests are separate targets. For integration,
obtain a compatible setup-envtest and Kubernetes test binaries on a connected
host, copy the API server and etcd to an isolated machine and set
`KUBEBUILDER_ASSETS` before `make test-integration`. Use a disposable kubeconfig.
The broader suite can require a real test cluster and installed CRDs.

## Pivot and member startup

Use a dedicated development cluster. The pivot needs Kubernetes credentials,
installed CRDs, serving key material and a webhook certificate directory.
Start from `make run-cube` with `KUBECONFIG`, `deploy/tls/tls.crt`,
`deploy/tls/tls.key` and `CHART_DIR=../kubecube-chart`. This starts real
controllers. The local `make run-warden` script assumes a pivot-local warden.
Use an explicit member name, member and pivot kubeconfigs, TLS paths and
`--pivot-cube-host` for a full member installation.

For a directly launched pivot, the following is a minimal settings overlay
for these listeners. Save it as `kubecube.yaml` and use `cube --config-file
./kubecube.yaml`. Alternatively `--use-config-file`, `-c` and `-C` search
`/etc/kubecube` followed by the working directory. Supplied YAML values win
over matching flags. Other flags and defaults remain in effect.

```yaml
apiServerOpts:
  httpConfig:
    bindAddr: 127.0.0.1
    securePort: 7443
    genericPort: 7777
    tlsCert: deploy/tls/tls.crt
    tlsKey: deploy/tls/tls.key
ctrlMgrOpts:
  webhookCert: deploy/tls
  webhookServerPort: 9443
  enableControllers: "*"
cubeLoggerOpts:
  logFile: logs/cube.log
```

LDAP uses `authMgrOpts.ldapConfig`, including `ldapIsEnable`, `ldapServer`,
`ldapPort`, the base DN and the search account. External login uses
`authMgrOpts.genericConfig`, including `genericAuthIsEnable`, `url` and an
optional `tlsCert` / `tlsKey` pair. Protect the entire configuration file.
JWT duration in `authMgrOpts.jwtConfig.tokenExpireDuration` is in seconds.

The generic HTTP port serves `/healthz`, `/log/level` and optional
`/swagger/index.html` with `--enable-swag`. Restrict this diagnostics
listener to trusted operators. Record the original GET result before PUT
of `{"level":"debug"}` and restore the original value with PUT. Changes
take effect immediately for application logs until restart. Kubernetes
client verbosity uses `--klog-level`. File rotation uses MB and days.

```sh
curl --fail http://127.0.0.1:7777/healthz
curl --fail --cacert "$CA_FILE" -H "Authorization: Bearer $TOKEN" \
  https://localhost:7443/api/v1/cube/clusters/capabilities
```

Use the host named by the certificate. When HTTPS is enabled it takes
precedence over the insecure port. The webhook is a separate HTTPS listener.
For missing ingress mappings compare the namespace and filenames printed at
startup against `--ingress-nginx-namespace`, `--ingress-nginx-tcp-configmap`
and `--ingress-nginx-udp-configmap`. Check each with `kubectl -n <ns> get cm <name>`.

A cluster-scope member runs controllers, admission, authentication and sync.
Namespace scope reports heartbeat and capabilities through the managed
namespace. The pivot creates its record. `--is-cluster-writable` does not
grant cluster-scope privileges or enable disabled controllers. A normal
warden reports every 3 seconds after the local readiness check (7 second
timeout). The pivot starts monitoring after 10 seconds. With a 20 second
scout interval the first scheduled check is around second 30, the next
around second 50. A missing or stale heartbeat at a check marks the member
abnormal. A fresh report restores normal. Inspect `status.lastHeartbeat`
and `status.reason` on the Cluster plus the next check in pivot logs.

## API workflows

[Import the Postman collection](api-v1.postman_collection.json) and use
individual requests with private environment variables. Login uses a cookie.
Keep the session and the downloaded kubeconfigs private. Disable automatic
redirects. The API root is `/api/v1/cube`. Never run the entire collection
against a live project.

- List users with `GET /user`. Create with `POST /user/` using metadata.name
  and spec.password. Malformed JSON and missing names are distinct input
  errors. Use `GET /user/template` and upload a CSV as `userInfoFile` to
  `POST /user/users`. Compare successCount and failedCount. Correct only
  the rows named in failedMessageList. OAuth callbacks use
  `GET /oauth/redirect` with provider-issued state. Key creation is
  `POST /key/create`. Revoke with `DELETE /key?accessKey=...`. The legacy
  `GET /key/token` takes credentials as parameters. Keep them out of shared
  collections, shell history and request logs.
- Inspect `GET /authorization/roles?user=...` and `GET /authorization/catalogue`.
  Check a Pod read using `POST /authorization/access`. Grant a project role
  via `POST /authorization/bindings` with exactly one subject, then check
  access again. Find the resulting binding name and namespace and use both
  with `DELETE /authorization/bindings`. Recheck access, including other
  inherited grants. `GET /authorization/daemonsets/level` and the original
  `deamonsets/level` spelling resolve to the same handler.
- Start onboarding with `GET /clusters/capabilities`. If `pushAvailable`
  permits a management installation, use `POST /clusters/add` with the
  authorized kubeconfig. For self-registration request `POST /install/token`,
  run its bootstrap command on the member, and let warden register through
  `POST /clusters/register`. Check `namespaceGrainAvailable` before offering
  namespace scope. After a timeout inspect `GET /clusters/info?cluster=...`
  before creating another record. Use `POST /clusters/<name>/retry` for an
  existing stalled member after fixing connectivity or permissions. Retry
  keeps the stored credential. Correct invalid credentials separately.
  Reissue expired bootstrap material only when another bootstrap is needed.
- For a Pod, inspect `GET /resources/catalog` for kind, plural, namespaced
  scope and supported version spans. Use the native proxy
  `/proxy/clusters/<c>/api/v1/namespaces/<ns>/pods/<pod>` for the object and
  `/extend/clusters/<c>/namespaces/<ns>/logs/<pod>?containerName=<container>`
  for logs. For unsupported versions check the catalog and
  `/extend/feature-config` before retrying. For 403 check the user, scope
  and subresource permission. Validate YAML as JSON with
  `POST /extend/clusters/<c>/yaml/deploy?dryRun=true` and a nonempty
  `objects` array. A bare object is rejected. Correct the named field or
  missing kind before repeating validation.

## Namespace lifecycle

All three operations are POSTs under `/clusters/nsquota` with a cluster and
space.metadata.name. Supply the tenant and project labels when creating
or adopting a space.

| Operation | Before | After |
|---|---|---|
| Base path | Name unused | New managed namespace with optional resourceQuota |
| `/onboard` | Existing unmanaged namespace | Project labels, propagated membership, optional quota and existing workloads |
| `/offboard` | Managed space | Existing namespace and workloads retained. Ownership labels, propagated bindings and the project's space quota removed |

On error inspect the member namespace labels, RoleBindings and ResourceQuotas,
then compare `GET /clusters/cuberesourcequotas` on the pivot. A quota failure
can leave an adopted namespace managed. An interrupted offboard can leave
ownership in place. Verify current objects before retrying and avoid
deleting the namespace to reverse adoption.

## Builds and CRDs

`make build` targets Linux and uses the host architecture by default.
`MULTI_ARCH=false` selects amd64. `make install-bundle` requires the sibling
installer and chart. Check member-bootstrap.sh, manifests.tar.gz and
kubecube-chart.tar.gz in the staging directory. Use `make image-plan` to
check the separate references before any `-multi-arch` target, which pushes
to the registry. Override IMAGE_CUBE, IMAGE_WARDEN, IMAGE_WARDEN_INIT and
IMAGE_MCP independently.

To build all four images locally, provide a local Alpine image of the
requested architecture, vendored Go dependencies, Helm, and the installer,
chart and hotplugs checkouts as siblings. Set `HOTPLUGS_DIR` for a different
checkout. The init image uses those packaged charts by default. Compile on
the build host and assemble without registry publication or target emulation.

```sh
arch=arm64
make local-images ARCH="$arch" ENGINE=podman BASE_IMAGE="localhost/alpine:$arch" \
  IMAGE_CUBE="localhost/cube:test-$arch" IMAGE_WARDEN="localhost/warden:test-$arch" \
  IMAGE_WARDEN_INIT="localhost/warden-init:test-$arch" IMAGE_MCP="localhost/mcp:test-$arch"
```

Use `amd64`, `arm64` or `arm` (v7), with distinct local tags for each
architecture. Duplicate component tags are rejected before compilation.
Verify the output locally with `podman image inspect` before deployment.
The temporary build context includes just the binaries, onboarding bundle,
local chart archive, install script and Dockerfile.

`make crd-plan` reads the context and instance counts for the checked-in
Kustomization. Back up all affected resources before `crd-apply` or
`crd-delete`. Both require `CONFIRM_CRDS` equal to the reviewed context.
Legacy `install` and `uninstall` target only CRDs. A CRD deletion destroys
all its instances.


## Workspace Helm

Deploy the matching Cube, web console and console proxy together. The production
Cube image installs Git and CA certificates. An offline image build needs a
preloaded `BASE_IMAGE` with Git 2.31 or later and the registry and Git server
trust roots. The Cube process needs a writable temporary directory. Restrict
its outbound connections to the repositories and artifact hosts you operate.

1. Open **Helm governance** as a platform administrator. Register an HTTPS Git
   clone URL, an HTTPS directory containing `index.yaml`, an OCI chart path
   such as `oci://registry.example.com/team/web`, or a reviewed `.tgz` up to
   950 KiB. An offline digest uses `sha256:` followed by 64 hex digits.
   Test, enable and grant the repository to specific projects. A grant is
   bound to the project's UID. Recreating the project requires a new grant.
2. For private sources, reference the name of a read-only credential Secret in
   the Cube namespace. Set label `helm.kubecube.io/credential=true` and
   annotation `helm.kubecube.io/host` to the exact host and optional port.
   Supply `username` and `password` in the Secret, using the provider's
   read-only token as the password if applicable. Keep credentials out of URLs.
3. Select a project space under **Workspace → Helm management**. Viewers need
   list access to Pods and Deployments for summaries. Full detail requires
   list and get on Secrets. Writers also need create and update on Secrets,
   create on Deployments and the actual permissions for every affected
   resource and hook. Uninstall requires delete on Secrets. Member operations
   impersonate the console account. Namespace-grain registrations are read-only.
4. Pick a chart version or a Git branch, tag or full commit. Git charts must
   include their dependencies. Verify the resolved commit, path, Values file,
   artifact digest and affected objects. Previews expire after 15 minutes.
   Uninstall and production changes require a second person. Other protected
   namespace patterns and mandatory approval are configurable. A platform
   administrator or authorized reviewer with update on
   `changerequests/approvals` in `app.kubecube.io` can review. A writer
   executes the approved change separately.

The API uses `/api/v1/cube/helm` with `tenant`, `project`, `cluster` and
`namespace` for workspace requests. Helm revisions live in the member
namespace. The pivot stores grants, approval state, source baselines, in-flight
input and history in Secrets of type `helm.kubecube.io/record` in the Cube
namespace. Protect these records like the underlying release Secrets and
include them in backups. Individual records have a 980 KiB limit.

If a request times out, look up the change ID and verify the member revision
before retrying. The API never automatically repeats an executing action.
Admission checks run per object and cannot reserve aggregate quota. A failed
action may leave a partial revision. Check events, then preview a rollback to
a successful revision or an uninstall. A rollback uses stored Helm history
and cannot restore external data. Revocation blocks new installs and upgrades.
Values-only edits use the installed chart unless Helm storage omitted child
charts, in which case the pinned source must still be available and authorized.

## Alert channel tests

[Approve a saved channel](alert-channel-test.md) before sending a test.
The default policy disables delivery. Check the current version, named
operators, destination and Secret references whenever a channel changes.
