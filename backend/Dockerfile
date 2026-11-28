# Stage 0: Buf code generation
FROM bufbuild/buf:latest AS generate
WORKDIR /workspace
COPY api ./api
RUN cd api && buf generate --template buf.gen.yaml

# Stage 1: Build Go binaries
FROM golang:1.26-alpine AS builder

ARG VERSION=dev
ARG BUILD_DATE=unknown
ARG GIT_COMMIT=none
ARG BUILT_BY=unknown

WORKDIR /app
COPY backend/go.mod backend/go.sum ./
RUN go mod download
COPY backend/ .
COPY --from=generate /workspace/backend/api/gen ./api/gen

RUN export GO_OS=$(go env GOOS) && \
    export GO_ARCH=$(go env GOARCH) && \
    export PKG="github.com/ChangChunCheng/secra/internal/config" && \
    export LDFLAGS="-X ${PKG}.Version=${VERSION} -X ${PKG}.BuildDate=${BUILD_DATE} -X ${PKG}.Commit=${GIT_COMMIT} -X ${PKG}.BuiltBy=${BUILT_BY} -X ${PKG}.OS=${GO_OS} -X ${PKG}.Arch=${GO_ARCH} -s -w" && \
    CGO_ENABLED=0 go build -ldflags="${LDFLAGS}" -o secra-server ./cmd/server/main.go && \
    CGO_ENABLED=0 go build -ldflags="${LDFLAGS}" -o secra ./cmd/cli/secra.go

# Stage 2: Final minimal runtime image
FROM gcr.io/distroless/static-debian12:latest
WORKDIR /app
COPY --from=builder /app/secra-server .
COPY --from=builder /app/secra /usr/local/bin/secra
COPY --from=builder /app/migrations ./migrations

EXPOSE 8080 50051
ENTRYPOINT ["./secra-server"]
