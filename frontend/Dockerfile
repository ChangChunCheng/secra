# Stage 0: Generate TypeScript types from Protobuf using buf image
FROM bufbuild/buf:latest AS proto-gen
WORKDIR /workspace
COPY api ./api
WORKDIR /workspace/api
RUN buf generate --template buf.gen.yaml

# Stage 1: Build the Next.js application
FROM node:22-alpine AS builder
WORKDIR /app

# Copy package files and install dependencies
COPY frontend/package*.json ./
RUN npm install

# Copy frontend source code
COPY frontend .

# Copy generated protobuf types from proto-gen stage
COPY --from=proto-gen /workspace/frontend/src/lib/gen ./src/lib/gen

# Set build-time environment variable
ARG NEXT_PUBLIC_API_URL=/api/v2
ENV NEXT_PUBLIC_API_URL=$NEXT_PUBLIC_API_URL
ENV SKIP_PROTO_GEN=true

# Build the Next.js app (skip prebuild proto generation, already done in stage 0)
RUN npm run build

# Stage 2: Serve static files AND proxy API / MCP / health endpoints via Nginx
FROM nginx:alpine
COPY --from=builder /app/out /usr/share/nginx/html

# Unified Nginx Configuration for SECRA v2
RUN cat <<'EOF' > /etc/nginx/conf.d/default.conf
server {
    listen 80;
    server_name localhost;

    # Backend REST API (/api/v2/*)
    location /api/ {
        proxy_pass http://server:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }

    # Streamable HTTP MCP Endpoint (/mcp)
    location /mcp {
        proxy_pass http://server:8080;
        proxy_http_version 1.1;
        proxy_buffering off;
        proxy_read_timeout 300s;
        proxy_set_header Connection "";
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }

    # Backend Health Probes
    location = /healthz {
        proxy_pass http://server:8080;
    }

    location = /readyz {
        proxy_pass http://server:8080;
    }

    # Dynamic Next.js Static Export Fallbacks
    location ~ ^/vulnerabilities/[^/]+/?$ {
        root /usr/share/nginx/html;
        try_files $uri $uri.html /vulnerabilities/CVE-2026-0001.html;
    }

    location ~ ^/teams/[^/]+/assets/?$ {
        root /usr/share/nginx/html;
        try_files $uri $uri.html /teams/default/assets.html;
    }

    location ~ ^/teams/[^/]+/alerts/?$ {
        root /usr/share/nginx/html;
        try_files $uri $uri.html /teams/default/alerts.html;
    }

    # Static Web UI Fallback
    location / {
        root /usr/share/nginx/html;
        try_files $uri $uri.html $uri/index.html /index.html;
    }
}
EOF

EXPOSE 80
CMD ["nginx", "-g", "daemon off;"]
