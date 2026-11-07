# Portfolio Backend API — niteshxe.dev

Production Express & MongoDB backend powering the portfolio API, contact form processing, Cloudflare Turnstile validation, admin dashboard, project showcases, and resume management.

---

## 🐳 Docker Deployment

### 1. Build the Docker Image
```bash
docker build -t portfolio-backend:latest .
```

### 2. Run the Container Standalone
```bash
docker run -d \
  --name portfolio-backend \
  -p 5001:5001 \
  --env-file .env \
  -v portfolio_uploads:/app/uploads \
  --restart unless-stopped \
  portfolio-backend:latest
```

### 3. Health Check
```bash
curl http://localhost:5001/api/health
# Returns: {"status":"healthy","uptime":...}
```

---

## 🚀 Push to Container Registry

### Push to GitHub Container Registry (GHCR)
```bash
# Authenticate with GHCR
echo $CR_PAT | docker login ghcr.io -u niteshxedev-byte --password-stdin

# Tag and Push
docker tag portfolio-backend:latest ghcr.io/niteshxedev-byte/portfolio-backend:latest
docker push ghcr.io/niteshxedev-byte/portfolio-backend:latest
```

### Push to Docker Hub
```bash
docker tag portfolio-backend:latest <your-dockerhub-username>/portfolio-backend:latest
docker push <your-dockerhub-username>/portfolio-backend:latest
```

---

## 🛠️ Environment Variables

| Variable | Description | Default |
|---|---|---|
| `PORT` | Listening server port | `5001` |
| `NODE_ENV` | Runtime environment mode | `production` |
| `MONGO_URI` | MongoDB Atlas / local connection URI | Required |
| `FRONTEND_URL` | Allowed origin for CORS | `https://niteshxe.dev` |
| `TURNSTILE_SITE_KEY` | Cloudflare Turnstile public site key | Required |
| `TURNSTILE_SECRET_KEY` | Cloudflare Turnstile private secret | Required |
| `ADMIN_USERNAME` | Admin login username | Required |
| `ADMIN_PASSWORD` | Admin login password | Required |
| `SESSION_SECRET` | HMAC secret for admin session tokens | Required |

