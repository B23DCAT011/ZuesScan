# Acme's web server (10.88.1.10): an up-to-date nginx whose only flaw is a deployment
# mistake on one virtual host. Port 80 and the default site on 8443 are clean; the
# site admin.acme.lab, on TLS port 8443, serves its Git metadata - with the deploy
# password in the remote's URL. A scan by address alone never sees it: it takes the
# name (found in DNS), sent both as the TLS SNI and as the Host header.
FROM nginx:1.28.0-alpine@sha256:30f1c0d78e0ad60901648be663a710bdadf19e4c10ac6782c235200619158284
RUN apk add --no-cache openssl \
 && mkdir -p /etc/nginx/tls \
 && for name in www admin; do \
      openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=$name.acme.lab" \
        -addext "subjectAltName=DNS:$name.acme.lab" \
        -keyout "/etc/nginx/tls/$name.key" -out "/etc/nginx/tls/$name.crt" 2>/dev/null; \
    done \
 && apk del openssl
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY site/ /srv/
# Kept as dot-git in the repository (Git does not track a folder named .git).
RUN mv /srv/admin/dot-git /srv/admin/.git
