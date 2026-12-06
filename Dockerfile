# Hardened OCI Container Image for TrustGate / VERITAS-8183 (Cloud & Ephemeral Sandbox Node)
# - Runs as unprivileged USER node (UID 1000, non-root)
# - Application source tree (/app/src, /app/contracts, /app/public) is locked read-only (chmod a-w)
# - Paired with docker-compose.security.yml & seccomp-veritas-profile.json for OS-level kernel hardening:
#   cap_drop=[ALL], no-new-privileges=true, read_only=true rootfs, and custom seccomp syscall filter.
FROM node:20-alpine

LABEL org.opencontainers.image.title="TrustGate / VERITAS-8183 MCP Security Auditor & Notary" \
      org.opencontainers.image.version="0.8.4" \
      org.opencontainers.image.source="https://github.com/adamgraymon/Own_adam" \
      io.veritas8183.security.sandbox="node-os-subprocess-permission-model-vm-honeypot" \
      io.veritas8183.security.capabilities="cap-drop-all" \
      io.veritas8183.security.seccomp="seccomp-veritas-profile.json" \
      io.veritas8183.security.rootfs="read-only-app-tree"

WORKDIR /app

COPY package.json package-lock.json* ./
RUN npm install --omit=dev && npm cache clean --force

COPY contracts ./contracts
RUN mkdir -p ./artifacts ./data/trust-orders && chown -R node:node /app
COPY --chown=node:node SECURITY.md README.md PRIVACY.md TERMS.md server.json seccomp-veritas-profile.json ./
COPY --chown=node:node public ./public
COPY --chown=node:node src ./src

# Lock code, contracts, and static assets as read-only so no runtime process can modify application files
RUN chmod -R a-w /app/src /app/contracts /app/public /app/package.json /app/SECURITY.md /app/README.md

ENV NODE_ENV=production
ENV PORT=3402

USER node

EXPOSE 3402

CMD ["node", "src/server.js"]
