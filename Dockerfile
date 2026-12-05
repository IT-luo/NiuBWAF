# ---------- 构建阶段 ----------
FROM golang:1.26.11-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
COPY third_party/coraza ./third_party/coraza
RUN go mod download
COPY main.go http_services.go maintenance.go data_permissions*.go hot_upgrade*.go program_health.go program_update_command.go ./
COPY deploy/niubwaf-program-update deploy/niubwaf-program-update@.service deploy/niubwaf-program-update.service deploy/niubwaf-program-update.timer ./deploy/
COPY internal ./internal
ARG NIUBWAF_INSTALL_STATS_RELEASE_URL
ARG NIUBWAF_VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=${NIUBWAF_VERSION} -X niubwaf/internal/installstats.OfficialReportURL=${NIUBWAF_INSTALL_STATS_RELEASE_URL}" -o /out/niubwaf .

# ---------- 运行阶段 ----------
FROM alpine:3.23
RUN apk upgrade --no-cache \
    && apk add --no-cache ca-certificates tzdata \
    && addgroup -S -g 10001 niubwaf \
    && adduser -S -D -H -u 10001 -G niubwaf niubwaf
WORKDIR /app
COPY --from=builder /out/niubwaf /app/niubwaf
COPY docker-entrypoint.sh /app/docker-entrypoint.sh
COPY third_party/coraza/LICENSE third_party/coraza/LOCAL-CHANGES.md /app/licenses/coraza/
RUN mkdir -p /app/data \
    && chown niubwaf:niubwaf /app/data \
    && chmod 0755 /app/niubwaf /app/docker-entrypoint.sh

ENV TZ=Asia/Shanghai
VOLUME /app/data
EXPOSE 8080 8443 9443

USER niubwaf
ENTRYPOINT ["/app/docker-entrypoint.sh"]
# The non-root container uses high ports internally. Compose publishes 80/443 on the host.
CMD ["-proxy", ":8080", "-tls", ":8443", "-admin", ":9443", "-data", "/app/data"]
