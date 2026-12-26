# Test one approved alert channel

The console's **渠道试发** action sends a fixed test to the actual recipients
of one saved AlertmanagerConfig channel. The editor's **预检此渠道** action
only validates configuration. An accepted test means the notification
provider accepted the request. Verify receipt with the intended recipients
before relying on the channel. This test does not run routing, grouping,
silencing, custom templates or retry logic.

## Approve a channel

By default every test is denied. Review the exact configuration, recipient
set and referenced Secrets before granting access. Use one entry per approved
target under `kubecube.alertTestApprovals` in a deployment overlay. The
chart serializes this list to `KUBECUBE_ALERT_TEST_APPROVALS` at startup.
Do not put URLs, messages, tokens or credential values into this policy.
The following addresses, identities and versions are fictitious.

```yaml
kubecube:
  alertTestApprovals:
    - target:
        cluster: east
        namespace: team
        config: oncall
        uid: cfg-1
        resourceVersion: "32"
        receiver: support
        channel: webhook
        number: 2
      users: [tester]
      allowRecovery: true
      host: hooks.example.invalid
      ip: 192.0.2.20
      port: 443
      secrets:
        - name: hooks
          uid: secret-1
          resourceVersion: "20"
```

The channel number starts at 1 within its receiver and type. The cluster
must support user impersonation. The named user needs get and patch on this
specific monitoring.coreos.com/v1alpha1 AlertmanagerConfig, plus get on
each referenced Opaque Secret in the same namespace. Keep grants scoped to
resource names. No additional cluster-wide Secret access is required.
Omit `secrets` when there are no references. A malformed policy or duplicated
target disables all tests. Recheck and redeploy the approvals whenever a
resource version, UID or provider IP changes. Remove approvals to revoke
access and complete the rollout on all replicas.

## Provider requirements

Use the exact TLS hostname, a pinned public IP and port. Tests use TLS 1.2
or later with the system trust store. The service connects directly without
DNS, proxy settings or HTTP redirects. It rejects unsupported custom HTTP
or TLS options and missing connection details.

| Channel | Required saved settings |
| --- | --- |
| `webhook` | HTTPS URL or `urlSecret` reference, which takes precedence. The payload carries a single KubeCubeChannelTest alert. |
| `wechat` | Corporate and agent IDs, `apiSecret`, and an explicit user, party or tag. The API base defaults to `https://qyapi.weixin.qq.com/cgi-bin/`. |
| `email` | Explicit sender, recipients and SMTP host with port. Use implicit TLS on 465 or mandatory STARTTLS on other ports. For authentication provide the username and a matching `authPassword` (PLAIN) or `authSecret` (CRAM-MD5) reference. |

## Confirm and verify

Select the saved channel and notification type, type the configuration name
and click **确认试发**. Recovery requires both `sendResolved` on that channel
and `allowRecovery` in the approval. The authenticated JSON request to
`POST /api/v1/cube/alerts/test` needs the `X-KubeCube-Alert-Test: confirm`
header, the exact target above, a phase (`firing` or `resolved`), `confirm`
equal to the config name, a fresh 32-character lowercase hexadecimal
`requestId` and an RFC3339 `requestedAt`. Synchronize browser and server clocks.

A pivot Lease labeled `kubecube.io/alert-channel-test=true` prevents repeat
attempts from all replicas for one minute per channel and phase. An unknown
outcome may still mean delivery. Check receipt before trying again. The UI
shows the time, channel and a redacted result. The service never retries.
