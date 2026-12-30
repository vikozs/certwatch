# certwatch

**The cluster thinks the certificate is fine. The browser disagrees.**

A TLS certificate expires. cert-manager renewed the Secret weeks ago, so every
dashboard is green — but the certificate a browser actually receives is served by
the load balancer in front of the cluster, and *that* one is three days from
expiry. Nobody is looking there, because nothing in Kubernetes knows it exists.

certwatch looks at the whole path a request takes — Routes, Ingresses,
cert-manager Certificates, TLS Secrets, **and the certificate actually served at
the public edge** — and tells you where they disagree, before a customer's
browser does.

```
$ certwatch scan --probe-edge

SEVERITY  DAYS  OBJECT                    ISSUE
CRITICAL  3     edge/api.example.com      Edge cert for api.example.com expires in 3 days
CRITICAL  -     route/apps/portal         Certificate does not cover the route host
CRITICAL  -2    secret/legacy/old-tls     Certificate EXPIRED 2 days ago
WARNING   -     route/apps/portal         Edge cert differs from the cluster's cert for this host
WARNING   12    certificate/apps/web      cert-manager Certificate is not Ready
```

## Why it exists

Most cert monitoring checks one layer: either the Secret in the cluster, or an
external uptime probe. The failures that actually cause outages live *between*
layers:

- The cluster Secret renewed, but the device that terminates public TLS still
  serves the old, now-expiring certificate.
- A Route's host isn't in the certificate's SANs, so browsers get a name
  mismatch even though the cert is perfectly valid.
- A Route carries an inline certificate that no cert-manager and no edge renewal
  will ever touch — a silent, unmanaged expiry.
- The edge is quietly serving a self-signed fallback because the real cert
  failed to load.

certwatch is built for the common architecture where **public TLS is terminated
by an external load balancer** (for example a NetScaler) *before* traffic reaches
the OpenShift/Kubernetes router. In that setup the cluster and the edge can drift
apart, and only a check that looks at both catches it. `--probe-edge` connects to
each host's `:443` and inspects the certificate really being served.

## Safe by design

certwatch **never writes to your cluster.** It reads resources through your
existing `oc`/`kubectl` credentials and parses certificates locally. `--probe-edge`
only opens outbound TLS connections to hosts already declared in your own
Routes and Ingresses. There is no `--fix`: it tells you what's wrong and the safe
way to fix it, and leaves the doing to you.

It also works fully offline. Point it at a directory of `kubectl get -o json`
dumps and it runs the same checks with no cluster access — useful for audits and
for triaging a cluster you can't reach directly.

## Install

```sh
go install github.com/vikozs/certwatch/cmd/certwatch@latest
```

Or grab a binary from the [releases](https://github.com/vikozs/certwatch/releases).

## Use

```sh
certwatch scan                     # cluster resources only
certwatch scan --probe-edge        # also inspect the cert served at :443
certwatch explain                  # full detail + the safe fix for each finding
certwatch scan -o json | jq        # for pipelines
certwatch scan --from ./dump       # offline, from kubectl -o json dumps
certwatch scan --fail-on warning   # non-zero exit for CI gates
```

Collect an offline dump like this (needs `jq`):

```sh
(
  set -euo pipefail
  umask 077
  mkdir dump
  # Routes: OpenShift only. Leave this line out on plain Kubernetes.
  oc get routes.route.openshift.io -A -o json |
    jq 'del(.items[].metadata.annotations, .items[].metadata.managedFields, .items[].spec.tls.key)' > dump/routes.json
  # Certificates: leave this line out if cert-manager is not installed.
  oc get certificates.cert-manager.io -A -o json > dump/certificates.json
  oc get ingresses -A -o json > dump/ingresses.json
  oc get secrets -A --field-selector type=kubernetes.io/tls -o json |
    jq '{items: [.items[] | {metadata: {name: .metadata.name, namespace: .metadata.namespace},
         type, data: {"tls.crt": .data["tls.crt"]}}]}' > dump/secrets.json
)
certwatch scan --from ./dump
```

The filters matter: `oc get secrets -o json` on its own writes every password and
private key in the cluster to disk. With them the dump holds public certificates
only. It still describes your cluster, so delete it when you are done.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Everything was checked, and `--fail-on` was not reached |
| 1 | A finding at or above the `--fail-on` severity exists |
| 2 | Bad command line, for example an unknown severity or rule |
| 3 | The scan failed, or something could not be checked |

A scan that could not read something never says it is clean. It lists what was
**not checked** (in JSON: `"complete": false` and `"not_checked"`) and exits with 3.
If a gap is expected, such as a host that is not reachable from where you run it,
add `--allow-incomplete`.

### Thresholds

`--warn-days` (default 30) and `--critical-days` (default 7) set when an
approaching expiry becomes a warning or a critical.

## Checks

| Rule | What it catches |
|---|---|
| `secret-cert-expiry` | A TLS Secret's certificate is expiring or already expired |
| `edge-cert-expiry` | The certificate served at the public edge is expiring |
| `edge-cluster-mismatch` | The edge serves a different cert than the cluster holds for that host |
| `host-not-covered` | A Route/Ingress host is not in the SANs of its certificate, or of the one served at the edge |
| `embedded-route-cert` | A Route carries an inline cert (an unmanaged expiry risk), critical once it expires or cannot be read |
| `certmanager-not-ready` | A cert-manager Certificate is not in a Ready state |
| `self-signed-at-edge` | The public edge is serving a self-signed certificate |
| `unreadable-tls-secret` | A TLS Secret holds no certificate that can be parsed |
| `orphaned-tls-secret` | A TLS Secret nothing references (informational) |

Run `certwatch rules` to list them.

## What it is not

certwatch is a read-only auditor, not a certificate manager. It does not issue,
renew, or install certificates — cert-manager and your edge tooling do that. It
tells you where those systems have a gap between them.

## License

Apache-2.0.
