# HTTPS test target: nginx on Debian 13 (OpenSSL 3.5, which supports X25519MLKEM768).
#   GROUPS     ssl_ecdh_curve value ("auto" = OpenSSL defaults, which include X25519MLKEM768)
#   PROTOCOLS  ssl_protocols value
#   PORT       TLS port; plain HTTP is always served on :80
ARG BASE=debian:trixie-slim
FROM ${BASE}
ARG GROUPS=auto
ARG PROTOCOLS="TLSv1.2 TLSv1.3"
ARG PORT=443
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends nginx openssl \
 && rm -rf /var/lib/apt/lists/* \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 -subj "/CN=pr0quant-test" \
      -keyout /etc/ssl/private/test.key -out /etc/ssl/certs/test.crt \
 && printf 'server {\n  listen 80 default_server;\n  return 200 "plain http\\n";\n}\nserver {\n  listen %s ssl default_server;\n  ssl_certificate /etc/ssl/certs/test.crt;\n  ssl_certificate_key /etc/ssl/private/test.key;\n  ssl_protocols %s;\n  ssl_ecdh_curve %s;\n  return 200 "pr0quant test\\n";\n}\n' \
      "$PORT" "$PROTOCOLS" "$GROUPS" > /etc/nginx/sites-enabled/default \
 && nginx -t
EXPOSE 80 ${PORT}
CMD ["nginx", "-g", "daemon off;"]
