FROM golang:1.22-alpine AS builder
# GOPROXY 可通过 --build-arg 覆盖;默认走国内镜像以适配受限网络
ARG GOPROXY=https://goproxy.cn,direct
ENV GOPROXY=${GOPROXY}
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o mfa-service ./cmd/server

FROM scratch
COPY --from=builder /app/mfa-service /mfa-service
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
EXPOSE 8080
USER 1000:1000
ENTRYPOINT ["/mfa-service"]
