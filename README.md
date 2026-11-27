# smtprelay

A small SMTP relay service to be used on Kubernetes.

Applications in the cluster hand their mail to smtprelay on port 25. It
optionally signs each message with DKIM and delivers it straight to the
recipient domain's mail servers, so there is no external mail provider in
between.

## How it works

For every message:

1. Take the recipient's domain (one recipient per message).
2. Look up its MX records, best preference first.
   - No MX records: use the domain itself, as RFC 5321 says to.
   - Null MX (`.`, RFC 7505): reject; the domain does not accept mail.
3. Sign the message with DKIM, if a key is loaded.
4. Try each MX host on port 25 in turn until one accepts the message:
   - announce `SMTP_HOSTNAME` in EHLO,
   - upgrade to TLS when the server offers STARTTLS (the certificate is verified),
   - log and collect the error if the host fails, then move to the next one.
5. If every host fails, return all of the errors to the sending client.

Delivery happens during the client's SMTP session. There is no queue: when
delivery fails the client receives the error and is responsible for retrying.

The inbound side is [`chrj/smtpd` v2](https://github.com/chrj/smtpd). A message
ends only at `<CRLF>.<CRLF>`, so a bare `<LF>.<LF>` stays body text. This
closes off SMTP smuggling, where text after a fake end-of-message runs as a
second transaction with a spoofed sender.

## Configuration

All settings come from environment variables:

| Variable            | Default       | Description                                              |
|---------------------|---------------|----------------------------------------------------------|
| `SMTP_LISTEN`       | `0.0.0.0:25`  | Address to listen on (the image sets `0.0.0.0:2525`)     |
| `SMTP_HOSTNAME`     | OS hostname   | Name in our greeting and in EHLO to remote servers (FQDN) |
| `SMTP_DKIMDOMAIN`   | `example.com` | DKIM signing domain (`d=`)                               |
| `SMTP_DKIMSELECTOR` | `default`     | DKIM selector (`s=`)                                     |
| `SMTP_DKIMKEY`      | `dkim.key`    | Key file name inside `/etc/smtprelay/dkim/`              |

In Kubernetes the OS hostname is the pod name, so set `SMTP_HOSTNAME` to a
real FQDN whose reverse DNS matches your egress IP. Receiving servers often
penalise mail that doesn't.

## DKIM

The key must be PEM encoded: PKCS#1 RSA (`RSA PRIVATE KEY`) or PKCS#8 RSA or
Ed25519 (`PRIVATE KEY`). Other key types are rejected when the app starts. If
the key cannot be loaded, the error is logged and mail is sent unsigned.

RSA is the safe choice, because not every receiver verifies Ed25519
signatures. To generate a key and the DNS record for it:

```sh
openssl genrsa -out dkim.key 2048

# Publish this as a TXT record at <selector>._domainkey.<domain>
echo "v=DKIM1; k=rsa; p=$(openssl rsa -in dkim.key -pubout -outform der 2>/dev/null | base64 -w0)"
```

## Container image

The image runs as an unprivileged user (UID 65532). Ports below 1024 need
root, so it listens on **2525**. Map it to 25 on the host if you need to:

```sh
docker run -p 25:2525 -e SMTP_HOSTNAME=relay.example.org \
  -v "$PWD/dkim:/etc/smtprelay/dkim:ro" dtheodoro/smtprelay
```

The key file must be readable by UID 65532.

Published tags are multi-arch (`linux/amd64` and `linux/arm64`), so `docker
pull` picks the right one for the machine.

### Building for other architectures

The Dockerfile cross-compiles: the Go builder runs on the build machine's own
platform and compiles for the platform given by `--platform`. No emulation
(QEMU) is needed, and an arm64 build on an amd64 machine takes seconds.

With Podman, build both architectures into one manifest list and push it:

```sh
podman build --platform linux/amd64,linux/arm64 \
  --manifest localhost/smtprelay-list .
podman manifest push --all localhost/smtprelay-list \
  docker://docker.io/dtheodoro/smtprelay:<tag>
```

With Docker:

```sh
docker buildx build --platform linux/amd64,linux/arm64 \
  --tag docker.io/dtheodoro/smtprelay:<tag> --push .
```

A tag holds either one image or one manifest list. Pushing a single-arch
image to an existing multi-arch tag replaces the whole tag, so always push
every architecture together.

## Deploying with Helm

The chart in `deployment/smtprelay` runs the pod as non-root with a read-only
root filesystem, all capabilities dropped and the `RuntimeDefault` seccomp
profile. The container listens on `containerPort` (2525). The Service exposes
it on `service.port` (25), so clients still connect to port 25.

The DKIM key comes from a Secret, mounted at `/etc/smtprelay/dkim`:

```sh
kubectl create secret generic dkim --from-file=dkim.key
```

| Value | Default | Description |
|---|---|---|
| `dkim.secretName` | `dkim` | Secret holding the key; `SMTP_DKIMKEY` names the file in it |
| `dkim.optional` | `true` | Start without the Secret and send unsigned mail. Set `false` to block startup until it exists |
| `containerPort` | `2525` | Port inside the pod (must be 1024 or higher) |
| `service.port` | `25` | Port clients connect to |

Set the environment through `envVars` in your values:

```yaml
envVars:
  - name: SMTP_HOSTNAME
    value: relay.example.org
  - name: SMTP_DKIMDOMAIN
    value: example.org
  - name: SMTP_DKIMSELECTOR
    value: default
```

```sh
helm upgrade --install smtprelay deployment/smtprelay -f my-values.yaml
```

Applications then send mail to `smtprelay:25` (the ClusterIP Service).
`helm test smtprelay` checks that the Service answers with an SMTP `220`
greeting.

## Development

Requires Go (see `go.mod` for the version) and GNU Make. With an older Go, the
`go` command downloads the required toolchain automatically. Docker and Helm
are needed only for their targets. Run `make help` for the full list.

```sh
make build        # bin/smtprelay
make test         # unit and end-to-end tests
make lint         # gofmt check and go vet
make run          # run locally on 127.0.0.1:2525
make smoke        # build the image and smoke-test it
make check        # lint, test, helm-lint (no Docker needed)
make vuln         # scan for known CVEs with govulncheck
make outdated     # list modules with newer versions
make ci           # everything CI runs
make test-race-docker  # race tests in a container, if you have no C compiler
```

Builds use `CGO_ENABLED=0` by default, so no C compiler is needed.
`make test-race` turns cgo on for the race detector and needs one.

The tests are hermetic: they use fake DNS answers and a fake mail server on
localhost, so they need neither network access nor port 25.

To build and deploy into a local cluster with [Skaffold](https://skaffold.dev),
run `make dev`.

CI (`.github/workflows/ci.yml`) runs on every push to `main` and on every pull
request, plus once a week so that new CVEs in unchanged dependencies are
noticed. It calls the same Makefile targets, so `make ci` reproduces it
locally:

- gofmt, `go vet` and `go test -race`,
- `govulncheck`, which fails on any known vulnerability the code can reach,
  in a dependency or in the Go standard library,
- Helm lint and render,
- an image build and a smoke test as non-root, with a read-only filesystem
  and no capabilities.

## Limitations

- **No authentication.** Anything that can reach the listen port can relay
  mail anywhere, signed with your DKIM key. Keep the Service internal to the
  cluster, and consider a NetworkPolicy.
- **No queue or retries.** A failed delivery is returned to the client.
- **One recipient per message.**
- **Limits on the inbound server** (smtpd defaults): messages up to 10 MB
  (advertised as `SIZE` in EHLO), and up to 100 concurrent connections.
- **Strict TLS.** If an MX offers STARTTLS with a certificate that doesn't
  verify, delivery to that host fails rather than falling back to plaintext.

## License

See [LICENSE.txt](LICENSE.txt).
