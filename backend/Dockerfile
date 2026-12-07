# Pinned Trivy binary from the official image (no curl | sh from the main branch)
FROM aquasec/trivy:0.76.2 AS trivy

FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    TRIVY_CACHE_DIR=/cache TRIVY_NO_PROGRESS=true TMPDIR=/tmp

COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py .

RUN useradd --system --uid 10001 --create-home app \
 && mkdir -p /cache && chown app:app /cache
USER app

# Pre-download the vulnerability DB so the first scan is fast. Trivy refreshes it
# automatically (every 24h) at scan time. The /cache volume is seeded from this.
RUN trivy image --download-db-only --cache-dir /cache --no-progress || echo "DB download skipped; will fetch on first scan"

EXPOSE 5000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/api/health', timeout=4)"

# One worker (shared in-memory cache + scan slot), threads for concurrent light requests
CMD ["gunicorn", "--bind", "0.0.0.0:5000", "--workers", "1", "--threads", "8", "--timeout", "400", "app:app"]
