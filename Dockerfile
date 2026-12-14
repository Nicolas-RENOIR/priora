# Priora : image légère (python slim, sans compilateur), utilisateur non root.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PRIORA_HOME=/app \
    PRIORA_CACHE_DIR=/var/cache/priora \
    STREAMLIT_BROWSER_GATHER_USAGE_STATS=false \
    STREAMLIT_SERVER_HEADLESS=true

WORKDIR /app

# Dépendances d'abord (couche mise en cache tant que pyproject.toml ne change pas)
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install ".[dev]"

COPY config ./config
COPY data ./data
COPY tests ./tests
COPY .streamlit ./.streamlit

RUN useradd --create-home --uid 1000 priora \
 && mkdir -p /var/cache/priora /app/docs /app/reports /app/imports \
 && chown -R priora /var/cache/priora /app/docs /app/reports /app/config
USER priora

EXPOSE 8501
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8501/_stcore/health', timeout=4)" || exit 1

CMD ["streamlit", "run", "src/priora/ui/app.py", "--server.address=0.0.0.0", "--server.port=8501"]
