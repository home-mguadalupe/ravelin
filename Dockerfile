FROM node:22-alpine

WORKDIR /app
ENV NODE_ENV=production

# Extra CA certificates (PEM *.crt in certs/), e.g. for a proxy or firewall that
# inspects TLS. Node and npm trust them on top of the built-in CAs.
COPY certs/ /tmp/certs/
RUN cat /tmp/certs/*.crt > /etc/ssl/extra-ca.pem 2>/dev/null; rm -rf /tmp/certs
ENV NODE_EXTRA_CA_CERTS=/etc/ssl/extra-ca.pem

COPY package.json package-lock.json ./
RUN npm ci --omit=dev && npm cache clean --force

COPY server.js ./
COPY lib ./lib
COPY public ./public
COPY scripts ./scripts
COPY db ./db

# data/ (master key, saved firewalls, push log) and backups/ hold secrets and
# are mounted as volumes; create them here so new volumes are owned by `node`.
RUN mkdir -p data backups && chown node:node data backups && chmod 700 data backups

USER node

# Listen on all interfaces; docker-compose.yml publishes the port on all host interfaces.
ENV BIND=0.0.0.0 PORT=5555
EXPOSE 5555
VOLUME ["/app/data", "/app/backups"]

CMD ["node", "server.js"]
