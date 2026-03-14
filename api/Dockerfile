FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    openssl curl build-essential libssl-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY app/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app/ .

RUN mkdir -p /app/ssl

COPY ssl/server.key /app/ssl/server.key
COPY ssl/server.crt /app/ssl/server.crt
COPY ssl/chain.pem  /app/ssl/chain.pem
COPY ssl/ca.crt     /app/ssl/ca.crt

RUN chmod 600 /app/ssl/server.key && \
    chmod 644 /app/ssl/server.crt

EXPOSE 8443

HEALTHCHECK --interval=15s --timeout=5s --start-period=15s --retries=3 \
  CMD curl -sf --insecure https://localhost:8443/health || exit 1

CMD ["python", "-m", "uvicorn", "main:app", \
     "--host", "0.0.0.0", \
     "--port", "8443", \
     "--ssl-keyfile", "/app/ssl/server.key", \
     "--ssl-certfile", "/app/ssl/chain.pem", \
     "--log-level", "info"]
