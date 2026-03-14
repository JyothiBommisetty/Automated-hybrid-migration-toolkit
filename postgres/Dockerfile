FROM postgres:16

RUN apt-get update && apt-get install -y --no-install-recommends \
    openssl curl bash \
    && rm -rf /var/lib/apt/lists/*

RUN mkdir -p /var/lib/postgresql/ssl && \
    chown postgres:postgres /var/lib/postgresql/ssl

COPY --chown=postgres:postgres ssl/server.key /var/lib/postgresql/ssl/server.key
COPY --chown=postgres:postgres ssl/server.crt /var/lib/postgresql/ssl/server.crt
COPY --chown=postgres:postgres ssl/ca.crt     /var/lib/postgresql/ssl/ca.crt
COPY --chown=postgres:postgres ssl/client.key /var/lib/postgresql/ssl/client.key
COPY --chown=postgres:postgres ssl/client.crt /var/lib/postgresql/ssl/client.crt

RUN chmod 600 /var/lib/postgresql/ssl/server.key && \
    chmod 600 /var/lib/postgresql/ssl/client.key && \
    chmod 644 /var/lib/postgresql/ssl/server.crt && \
    chmod 644 /var/lib/postgresql/ssl/ca.crt

COPY init/ /docker-entrypoint-initdb.d/

EXPOSE 5432

HEALTHCHECK --interval=15s --timeout=5s --start-period=20s --retries=5 \
  CMD pg_isready -U postgres || exit 1
