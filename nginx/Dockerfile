FROM nginx:1.25

RUN apt-get update && apt-get install -y --no-install-recommends \
    openssl curl bash \
    && rm -rf /var/lib/apt/lists/*

RUN rm -f /etc/nginx/conf.d/default.conf

COPY conf/nginx.conf     /etc/nginx/nginx.conf
COPY conf/server.conf    /etc/nginx/conf.d/server.conf
COPY html/               /usr/share/nginx/html/

RUN mkdir -p /etc/nginx/ssl

COPY ssl/server.key  /etc/nginx/ssl/server.key
COPY ssl/server.crt  /etc/nginx/ssl/server.crt
COPY ssl/chain.pem   /etc/nginx/ssl/chain.pem
COPY ssl/ca.crt      /etc/nginx/ssl/ca.crt

RUN chmod 600 /etc/nginx/ssl/server.key && \
    chmod 644 /etc/nginx/ssl/server.crt

EXPOSE 80 443

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
  CMD curl -sf --insecure https://localhost/health || exit 1

CMD ["nginx", "-g", "daemon off;"]
