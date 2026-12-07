# ── Stage 1: build the Svelte UI ──
FROM node:22-alpine AS ui
WORKDIR /ui
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

# ── Stage 2: Flask app ──
FROM python:3.11-slim

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    gosu \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py serve.py ./
# Legacy template is kept only as a fallback if the UI build is missing
COPY templates templates/
COPY --from=ui /ui/dist frontend_dist/
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh

RUN chmod +x /usr/local/bin/docker-entrypoint.sh \
    && groupadd --gid 10001 hubrise \
    && useradd --uid 10001 --gid hubrise --create-home --home-dir /home/hubrise --shell /usr/sbin/nologin hubrise \
    && mkdir -p /app/data \
    && chown -R hubrise:hubrise /app

EXPOSE 5000

ENV FLASK_APP=app.py
ENV PYTHONUNBUFFERED=1
ENV PYTHONDONTWRITEBYTECODE=1
ENV PUID=1000
ENV PGID=1000

ENTRYPOINT ["docker-entrypoint.sh"]
CMD ["python", "serve.py"]
