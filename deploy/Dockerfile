# Multi-stage Linux container for public cloud Demo URL deployment
# (Fly.io, Render, Railway, Cloud Run, or self-hosted VPS).
#
# Build context must be the repository root `d:\proyectos\rush` so Cargo compiles
# the latest exactor-mcp-guard from source (including /_guard/studio and /_guard/ledger)
# and Python packages certainty-guard + telepathy_db_sentinel + the unified gateway.
#
# Example:
#   docker build -f techex-london-2027-hackathon/deploy/Dockerfile -t exactor-assurance-demo .
#   docker run -p 8090:8090 exactor-assurance-demo

FROM rust:1.85-slim AS rust-builder
WORKDIR /build
RUN apt-get update && apt-get install -y --no-install-recommends pkg-config && rm -rf /var/lib/apt/lists/*
COPY exactor-mcp-guard /build/exactor-mcp-guard
WORKDIR /build/exactor-mcp-guard
RUN cargo build --release

FROM python:3.12-slim AS runtime
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    USE_ENTERPRISE_STACK=0 \
    EXACTOR_MCP_GUARD_BIN=/usr/local/bin/exactor-mcp-guard \
    PORT=8090

COPY --from=rust-builder /build/exactor-mcp-guard/target/release/exactor-mcp-guard /usr/local/bin/exactor-mcp-guard
RUN chmod +x /usr/local/bin/exactor-mcp-guard

COPY telepathy_db_sentinel /app/telepathy_db_sentinel
COPY certainty-guard /app/certainty-guard
COPY techex-london-2027-hackathon /app/techex-london-2027-hackathon

RUN pip install --no-cache-dir \
    fastapi uvicorn httpx pyyaml scikit-learn numpy \
    && pip install --no-cache-dir --no-deps -e /app/certainty-guard

EXPOSE 8090
RUN chmod +x /app/techex-london-2027-hackathon/deploy/entrypoint.sh
ENTRYPOINT ["/app/techex-london-2027-hackathon/deploy/entrypoint.sh"]
