# ==============================================================================
# Production Dockerfile: High-Performance Express + MongoDB Backend API
# Portfolio Backend Service — niteshxe.dev
# Optimized for: Linux Mint Host, Coolify Deployment, LAN (192.168.31.127:5001) & Tunnels
# ==============================================================================

# Base image: Official Node.js 22 LTS on lightweight Alpine Linux
FROM node:22-alpine AS runner

# Hardened environment defaults
ENV NODE_ENV=production
ENV PORT=5001

# Set active workspace directory
WORKDIR /app

# Install production dependencies only with layer caching
COPY package*.json ./
RUN npm ci --omit=dev --no-audit --no-fund && npm cache clean --force

# Copy application source code, EJS view templates, and default assets
COPY server.js ./
COPY views/ ./views/
COPY uploads/projects/ ./uploads/projects/
COPY uploads/resume/ ./uploads/resume/
COPY Procfile ./
COPY render.yaml ./

# Ensure uploads hierarchy exists with proper non-root node user permissions
# (Alpine node user UID 1000:1000 aligns seamlessly with Linux Mint host UID 1000)
RUN mkdir -p uploads/projects uploads/resume && chown -R node:node /app

# Switch to non-root user for security hardening and host volume permission alignment
USER node

# Expose backend API and dashboard port
EXPOSE 5001

# Native Node.js 22 health check (Zero curl/wget dependencies needed)
HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:' + (process.env.PORT || 5001) + '/api/health').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

# Production Entrypoint
CMD ["node", "server.js"]
