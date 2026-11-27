# The builder runs on the build machine's own platform and cross-compiles for
# the target (TARGETOS/TARGETARCH come from `--platform`). Nothing runs under
# emulation, so `--platform linux/arm64` builds quickly on an amd64 machine.
FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS builder
ARG TARGETOS
ARG TARGETARCH
ENV CGO_ENABLED=0

# Unprivileged user. It is created here, rather than in the final stage, so
# the final stage needs no RUN step (and no emulation for a foreign platform).
ARG UID=65532
RUN addgroup -g ${UID} smtprelay \
 && adduser -D -H -u ${UID} -G smtprelay -s /sbin/nologin smtprelay

WORKDIR /src
COPY . .

RUN GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -o smtprelay ./cmd/smtprelay

FROM alpine:3.24

ARG UID=65532
COPY --from=builder /etc/passwd /etc/group /etc/

WORKDIR /app
COPY --from=builder /src/smtprelay .

# Ports below 1024 need root, so listen on 2525 and let the Kubernetes Service
# (or `docker run -p 25:2525`) expose it as 25.
ENV SMTP_LISTEN=0.0.0.0:2525
EXPOSE 2525
USER ${UID}:${UID}

CMD ["/app/smtprelay"]
