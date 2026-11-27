FROM golang:1.27-alpine AS builder
ENV CGO_ENABLED=0

WORKDIR /src
COPY . .

RUN go build -trimpath -o smtprelay ./cmd/smtprelay

FROM alpine:3.24

# Unprivileged user; ports below 1024 need root, so listen on 2525 and let the
# Kubernetes Service (or `docker run -p 25:2525`) expose it as 25.
ARG UID=65532
RUN addgroup -g ${UID} smtprelay \
 && adduser -D -H -u ${UID} -G smtprelay -s /sbin/nologin smtprelay

WORKDIR /app
COPY --from=builder /src/smtprelay .

ENV SMTP_LISTEN=0.0.0.0:2525
EXPOSE 2525
USER ${UID}:${UID}

CMD ["/app/smtprelay"]
