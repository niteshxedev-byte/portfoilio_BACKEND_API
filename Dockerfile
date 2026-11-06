# ==============================================================================
# Production Dockerfile: High-Performance Express + MongoDB Backend API
# Portfolio Backend Service — niteshxe.dev
# ==============================================================================

# Base image: Official Node.js 22 LTS on lightweight Alpine Linux
FROM node:22-alpine AS runner

# Hardened environment defaults
ENV NODE_ENV=production
ENV PORT=5001

# Set active workspace directory
WORKDIR /app

# Install curl/wget for reliable healthcheck probes
RUN apk add --no-cache wget

# Install production dependencies only with layer caching
COPY package*.json ./
RUN npm ci --omit=dev --no-audit --no-fund && npm cache clean --force

# Copy application source code, EJS view templates, and default assets
COPY server.js ./
COPY views/ ./views/
COPY uploads/projects/ ./uploads/projects/
COPY Procfile ./
COPY render.yaml ./

# Ensure uploads hierarchy exists with secure non-root permissions
RUN mkdir -p uploads/projects uploads/resume \
    && chown -R node:node /app

# Switch to unprivileged user for runtime security
USER node

# Expose backend API and dashboard port
EXPOSE 5001

# Automated Container Healthcheck Probe
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD wget -q -O /dev/null "http://localhost:${PORT:-5001}/api/health" || exit 1

# Production Entrypoint
CMD ["node", "server.js"]
