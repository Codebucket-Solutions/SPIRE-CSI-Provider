# SPIRE provider for the Secrets Store CSI Driver

Gives Kubernetes pods their SPIFFE identity as files, without a sidecar.

```
kubelet -> Secrets Store CSI Driver -> this provider -> SPIRE agent (Delegated Identity API)
```

Each pod gets `tls.crt`, `tls.key`, `ca.crt` and one file for each configured token.
The files are replaced together before they expire. Applications must read them again,
and must stop if `tls.crt` is missing: if the driver is killed during a pod's first mount,
the pod can start with an empty folder.

## How a pod is identified

- The pod's namespace, UID and service account are the ones the kubelet reports. SPIRE is asked by UID.
- The pod's `SecretProviderClass` must be named `workload-identity` (`-class-name`) or after the pod's
  service account. A CI job's pod therefore cannot use the class meant for the runner's service account.
  Any other name is refused.
- The certificate and every token have the same SPIFFE ID, inside the pod's own namespace.
- Token audiences are set on the command line. `{namespace}` in an audience becomes the pod's namespace,
  for example `-token=token=app://{namespace}`. `{app}` is the namespace without the `-environment-suffix`
  at its end: with `-environment-suffix=-staging`, `shop` and `shop-staging` both get `app://shop` from
  `app://{app}`. Environments then share an audience, so receivers must also check the SPIFFE ID (subject).
- All other settings in the pod or its `SecretProviderClass` are ignored.

## The two types

The `type` parameter of the class decides what else it may choose.

**`app`**, also when `type` is absent or anything other than `custom`. Everything is fixed: the ID is
`spiffe://<trust domain><id prefix><namespace>` and the audience is the configured one. The `subject` and
`audience` parameters are ignored, so a mistake there never stops the renewals of running pods. Use an
admission policy to refuse new pods of such a class, with a clear message.

```yaml
apiVersion: secrets-store.csi.x-k8s.io/v1
kind: SecretProviderClass
metadata:
  name: workload-identity
  namespace: shop
spec:
  provider: spire
  parameters:
    type: app # the driver requires at least one parameter
```

**`custom`** may choose two things, both optional:

- `audience` replaces the configured audience. It needs `-audience-pattern`, which must match the whole
  value, otherwise the request is refused, and exactly one `-token`. Without the pattern it is ignored.
- `subject` is not read by the provider. An admission rule must copy it to the pod's registration in SPIRE.
  The provider accepts the registered ID if it is `<id prefix><namespace>` or `<id prefix><namespace>/<name>`,
  where `<name>` is one segment of lower-case letters, digits and `-`, at most 63 characters. A running pod
  keeps its registered ID until it is restarted, even if the class changes.

```yaml
apiVersion: secrets-store.csi.x-k8s.io/v1
kind: SecretProviderClass
metadata:
  name: worker # pods with the service account "worker"
  namespace: shop
spec:
  provider: spire
  parameters:
    type: custom
    subject: spiffe://example.org/app/shop/worker
    audience: app://bank
```

## Requirements

- SPIRE agent with `admin_socket_path`, and this provider's SPIFFE ID in `authorized_delegates`.
- Pods registered with the selector `k8s:pod-uid:<uid>`, as the SPIRE Controller Manager does.
- Secrets Store CSI Driver with `--enable-secret-rotation=true` and **`--rotation-poll-interval=0s`**,
  and a `CSIDriver` object with `podInfoOnMount: true` and `requiresRepublish: true`.
  With a longer interval, the driver can report a failed first mount as successful,
  and the pod starts without its files.

## Image

`ghcr.io/codebucket-solutions/spire-csi-provider`, for amd64 and arm64. Pin it by digest.
To check that it was built by this repository:

```
gh attestation verify oci://ghcr.io/codebucket-solutions/spire-csi-provider:<version> --repo Codebucket-Solutions/SPIRE-CSI-Provider
```

## Flags

| Flag | Default |
|---|---|
| `-trust-domain` | required |
| `-token file=audience` | none, repeatable |
| `-audience-pattern` | none (the `audience` parameter is ignored) |
| `-class-name` | `workload-identity` |
| `-id-prefix` | `/app/` |
| `-environment-suffix` | none |
| `-socket` | `/provider/spire.sock` |
| `-admin-socket` | `/run/spire/private/admin.sock` |
| `-kubelet-pods` | `/var/lib/kubelet/pods` |
| `-metrics-address` | `:8080` (`/metrics`, `/healthz`, `/readyz`) |
| `-timeout` | `25s` |

## Security

**A pod's inline `volumeAttributes` override the parameters of its class. Block `type`, `audience` and
`subject` there with an admission policy. Otherwise any pod can make itself `custom` and choose its audience.**

Whoever can write a `SecretProviderClass` of type `custom` chooses the token audience and, through the
admission rule, the name below the namespace. The cluster must protect these classes. The class name rule
does not stop someone who can choose a pod's service account.

The provider can get the identity of every pod on its node, so treat it like root on that node.
It needs root to open the two sockets, but not a privileged container. Never give
applications access to the SPIRE admin socket or the provider socket: block `hostPath` volumes
in application namespaces. Allow only your monitoring to reach the metrics port.

The files are readable by every user inside the pod, because the provider cannot know which
user the application runs as. Credentials are never logged.

## Tests

`go test -race ./...` runs the unit and security tests. `soak` runs the real driver code
with real mounts for as long as you like, and injects failures.
