FROM python:3.12.16-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PORT=8000

WORKDIR /app

COPY pyproject.toml README.md ./
COPY docs/PROBLEM.md ./docs/PROBLEM.md
COPY src/ ./src/

RUN python -m pip install --no-cache-dir . \
    && groupadd --system kubeguard \
    && useradd --system --gid kubeguard --home-dir /home/kubeguard --create-home kubeguard \
    && chown -R kubeguard:kubeguard /app

USER kubeguard

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
    CMD python -c "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:' + os.getenv('PORT', '8000') + '/health', timeout=2)" || exit 1

CMD ["sh", "-c", "uvicorn kubeguard.api:app --host 0.0.0.0 --port ${PORT:-8000}"]
