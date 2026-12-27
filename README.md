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

- Only the pod namespace and UID that the kubelet reports are used.
- The SPIFFE ID must be `spiffe://<trust domain><id prefix><namespace>`. Any other answer is refused.
- Token audiences are set on the command line. `{namespace}` in an audience becomes the pod's namespace,
  for example `-token=token=app://{namespace}`. `{app}` is the namespace without the `-environment-suffix`
  at its end: with `-environment-suffix=-staging`, `shop` and `shop-staging` both get `app://shop` from
  `app://{app}`. Environments then share an audience, so receivers must also check the SPIFFE ID (subject).
- With `-audience-pattern`, the `audience` parameter of the `SecretProviderClass` replaces the token's audience.
  The regular expression must match the whole value, otherwise the request is refused. It needs exactly one
  `-token`. Without the parameter, the configured audience is used. A pod's inline `volumeAttributes` can
  override the class, so if only the class may choose, block an `audience` attribute there with an admission policy.
- All other settings in the pod or its `SecretProviderClass` are ignored.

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
| `-id-prefix` | `/app/` |
| `-environment-suffix` | none |
| `-socket` | `/provider/spire.sock` |
| `-admin-socket` | `/run/spire/private/admin.sock` |
| `-kubelet-pods` | `/var/lib/kubelet/pods` |
| `-metrics-address` | `:8080` (`/metrics`, `/healthz`, `/readyz`) |
| `-timeout` | `25s` |

## In each namespace

```yaml
apiVersion: secrets-store.csi.x-k8s.io/v1
kind: SecretProviderClass
metadata:
  name: identity
spec:
  provider: spire
  parameters:
    audience: app://shop # optional, used only with -audience-pattern
    # The driver requires a parameter. Without any other, set version: "1", which is ignored.
```

## Security

**With `-audience-pattern`, whoever can write a `SecretProviderClass` or a pod's volume attributes chooses
the token audience. The cluster must protect both.**

The provider can get the identity of every pod on its node, so treat it like root on that node.
It needs root to open the two sockets, but not a privileged container. Never give
applications access to the SPIRE admin socket or the provider socket: block `hostPath` volumes
in application namespaces. Allow only your monitoring to reach the metrics port.

The files are readable by every user inside the pod, because the provider cannot know which
user the application runs as. Credentials are never logged.

## Tests

`go test -race ./...` runs the unit and security tests. `soak` runs the real driver code
with real mounts for as long as you like, and injects failures.
