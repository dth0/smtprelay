# AGENTS.md

Guidance for coding agents working in this repository. Read `README.md` for
what the service does and how it is deployed.

> **Always update the documentation in the same change as the code.** A change
> is not finished until `README.md` and this file describe what it does. See
> [Documentation](#documentation).

## Project at a glance

- An SMTP relay for Kubernetes, written in Go. It takes mail on port 25,
  optionally DKIM-signs it, and delivers it directly to the recipient's MX hosts.
- All of the code is in `cmd/smtprelay/main.go`, with its tests in
  `cmd/smtprelay/main_test.go`.
- Dependencies: `github.com/chrj/smtpd/v2` (inbound server; the v2 API is
  context-based and `Envelope.Data` is an `io.ReadCloser` stream),
  `github.com/emersion/go-msgauth/dkim` (signing),
  `github.com/kelseyhightower/envconfig` (config), and the standard library
  `net/smtp` (outbound).
- Module path: `github.com/dth0/smtprelay`.

## Layout

| Path | What it is |
|---|---|
| `cmd/smtprelay/main.go` | Config, key loading, the `relay` handler, MX lookup, delivery |
| `cmd/smtprelay/main_test.go` | Hermetic unit and end-to-end tests |
| `Dockerfile` | Two-stage build: a `golang:<ver>-alpine` builder that cross-compiles for `--platform`, then a pinned `alpine:<ver>` running as UID 65532 on port 2525 |
| `deployment/smtprelay/` | Helm chart (Deployment, ClusterIP Service, ServiceAccount, `helm test` pod) |
| `Makefile` | Build, test, lint, Docker and Helm targets (`make help`); CI calls these |
| `skaffold.yaml` | Local build and deploy loop |
| `.github/workflows/ci.yml` | Runs `make lint`, `test-race`, `vuln`, `smoke`, `helm-lint`, `helm-template`; weekly as well |

## Commands

Use the Makefile; `make help` lists every target.

```sh
make build          # bin/smtprelay
make test           # go test
make lint           # gofmt check and go vet
make fmt            # gofmt -w
make check          # lint, test, helm-lint (no Docker needed)
make smoke          # docker build, then a hardened run that checks for a 220 greeting
make vuln           # govulncheck (version pinned in the Makefile)
make outdated       # modules with newer versions
make ci             # everything CI runs (test-race needs a C compiler)
make test-race-docker  # race tests in a golang container, no gcc needed
```

Builds default to `CGO_ENABLED=0`. `make test-race` turns cgo on, so it needs
gcc; CI runs it.

Before you finish a change:

1. Run `make check`, and `make smoke` if you touched the Dockerfile or the
   chart. They must pass.
2. Update the documentation (see [Documentation](#documentation)).

CI only calls Makefile targets. To change what CI checks, change the Makefile
target, not the workflow's inline commands.

## How the code is structured

- `NewConfig()` reads the `SMTP_*` environment variables into `Config`. An
  empty `Hostname` falls back to `os.Hostname()`.
- `loadPrivateKey(file)` reads `DKIMPATH/<file>` and calls
  `parsePrivateKey(data)`, which is the part that can be tested.
- `relay` holds everything the handler depends on:
  - `hostname`: the name sent in EHLO,
  - `port`: the remote SMTP port, `"25"` in production,
  - `dkim`: `*dkim.SignOptions`, where `nil` turns signing off,
  - `lookupMX`: `net.LookupMX` in production.

  Tests swap `port` and `lookupMX` to point delivery at a local fake server.
  Add any new external dependency the same way, as a field on `relay`, rather
  than as a package global.
- `newServer(hostname, r)` builds the inbound `smtpd.Server`. It sets
  `Hostname`, `MaxRecipients: 1` and `Handler`. `main()` and the tests both
  use it, so put any new server setting here.
- `relay.handle` is the `smtpd` handler, and `relay.relay` does the work. It
  reads the body once with `io.ReadAll`, because it may go to several hosts.
  Then it runs `getDomain` and `lookupMailHosts`, signs if DKIM is on, and
  calls `deliver` for each host until one succeeds. A plain `error` reaches
  the client as a temporary failure. Return an `smtpd.Error` to choose the
  reply code.
- `deliver(addr, helo, from, to, data)` does one SMTP transaction: dial, EHLO,
  STARTTLS when offered, MAIL, RCPT, DATA, QUIT.
- On SIGINT or SIGTERM, `main()` calls `Shutdown` with `shutdownTimeout`
  (25s). That leaves in-flight sessions time to finish within Kubernetes'
  default 30s grace period.

## Behaviour that must not regress

Each of these has a test. If you change one on purpose, update the test and
the README in the same change.

- A key file that isn't PEM returns an error; it never panics.
- Only RSA (PKCS#1 or PKCS#8) and Ed25519 (PKCS#8) keys are accepted, because
  DKIM defines no other algorithms.
- EHLO and the inbound greeting use the configured hostname, never
  `localhost`.
- The inbound server takes one recipient per message.
- No SMTP smuggling: a bare `<LF>.<LF>` (or CR) is body text, never the end of
  a message, so no second transaction is relayed. `TestInboundIgnoresSmuggledMessage`
  covers this. Keep it passing whenever you change or upgrade `smtpd`.
- STARTTLS is used when offered, and the certificate is verified against the
  MX hostname. Don't add `InsecureSkipVerify` or a silent fallback to plaintext.
- No MX records, or a not-found DNS answer: deliver to the domain itself.
  Other DNS errors are returned.
- A null MX (a single `.` record) is rejected without trying to deliver.
- MX hosts are tried in order. Each failure is logged, and the final error
  joins every host's error.
- The message body is forwarded unchanged when DKIM is off.
- The container runs as non-root, with a read-only root filesystem and no
  capabilities. Don't add anything that needs root, a writable filesystem or
  a port below 1024 inside the container. CI's smoke test enforces this.
- The image builds for any platform without emulation. The builder stage is
  `FROM --platform=$BUILDPLATFORM` and builds with `GOOS=$TARGETOS
  GOARCH=$TARGETARCH`. The final stage has no `RUN` step (the user is
  created in the builder, and `/etc/passwd` and `/etc/group` are copied
  over). Don't add a `RUN` to the final stage: it would need QEMU for foreign
  platforms. Check with `docker build --platform linux/arm64 .`.

## Writing tests

- Keep tests hermetic: no real DNS, no outside network, no port 25, no files
  under `/etc`.
- Use the helpers in `main_test.go`:
  - `startFakeMX(t, tlsConfig)`: an `smtpd` server on `127.0.0.1:0` that
    records the EHLO name and the envelope.
  - `staticMX(hosts...)`: a fake `lookupMX`.
  - `closedPort(t)`: a port with nothing listening on it.
  - `selfSignedTLS(t)`: an untrusted server certificate.
  - `startRelay(t, r)`: the production inbound server (`newServer`) on
    `127.0.0.1:0`. Drive it with `smtpSession(t, addr, script)`, which sends
    raw SMTP and returns the server's replies.
- To make one MX fail while another works, use `::1` as the failing host. The
  fake server listens only on `127.0.0.1`.
- `smtpd` hands the handler message data with LF line endings, and `net/smtp`
  writes CRLF on the wire. Test messages use LF so that they match production.
- Generate keys inside the test. Don't commit key files.

## Dependencies and CVEs

- Before you add or upgrade a module, run `make vuln` and `make test`.
- `go version -m bin/smtprelay` lists the modules that are actually compiled
  in. Updates that `make outdated` shows for other modules don't change the
  binary.
- The Dockerfile's `golang:<minor>-alpine` builder gets the newest patch
  release, and with it the standard library's security fixes, every time the
  image is rebuilt.
- To upgrade govulncheck, bump `GOVULNCHECK_VERSION` in the Makefile.
- In CI, install Go as the newest patch of the `go.mod` minor (`go-version:
  1.27` plus `check-latest`). Don't use `go-version-file: go.mod`: it installs
  exactly the `go` line (for example 1.27.4), so govulncheck reports standard
  library CVEs that are fixed in the Go the image is built with.

## Documentation

Always update the docs in the same change as the code, even when nobody asked
you to. Don't leave it for a follow-up. A reviewer should be able to read the
docs and find exactly what the code does.

| If you change… | Update |
|---|---|
| Anything users or operators see: behaviour, config, ports, limits, security properties | `README.md` |
| An `SMTP_*` variable or `Config` default | The configuration table in `README.md` |
| Helm values or templates | The Helm section and values table in `README.md` |
| A Makefile target, or what CI runs | The command lists in `README.md` and here, and the CI description in `README.md` |
| Code structure, a test helper, a convention or an invariant | The relevant section of this file |
| A deliberate behaviour change | "Behaviour that must not regress" here, the test, and `README.md` |
| A dependency or the Go version | The dependency notes here, and any version that a doc names |
| A known gap being closed, or a new one | "Known gaps" here and "Limitations" in `README.md` |

Before you finish, search the docs for names you changed or removed (`grep -n
<old name> README.md AGENTS.md`) so that nothing stale is left. Keep examples
runnable: if a doc shows a command, run it.

## Keep these in sync

- The Go version in `go.mod` and the `golang:` builder image in `Dockerfile`.
  CI's docker build fails when they drift.
- The `Config` fields and defaults, and the configuration table in `README.md`.
- `DKIMPATH` and the volume `mountPath` in
  `deployment/smtprelay/templates/deployment.yaml`.
- The container port. `SMTP_LISTEN` and `EXPOSE` in the `Dockerfile` must match
  `containerPort` in `values.yaml`; the chart also sets `SMTP_LISTEN` from it.
- The non-root UID 65532, used in the `Dockerfile` (both stages) and in
  `podSecurityContext`.
- Published image tags are multi-arch (amd64 and arm64). Push every
  architecture together, as a manifest list: a single-arch push replaces the
  whole tag. The commands are in `README.md` under "Building for other
  architectures".
- When the chart changes, bump `version` in `Chart.yaml` (and the release
  `version` in `skaffold.yaml`).

## Known gaps (not bugs to fix silently)

These are deliberate or still open. Ask before changing them:

- No SMTP authentication or sender allowlist. This is an open relay inside the cluster.
- No queue or retries. Delivery is synchronous.
- `MaxRecipients: 1`.
- `image.tag` defaults to `latest` rather than to the chart's `appVersion`,
  because no versioned images are published yet.
