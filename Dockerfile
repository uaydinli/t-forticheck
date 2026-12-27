FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONPATH=/app

WORKDIR /app

COPY pyproject.toml README.md AGENTS.md ./
COPY t_forticheck ./t_forticheck
COPY rag ./rag
COPY docs ./docs

RUN pip install --no-cache-dir . \
    && python rag/ingest.py \
    && python rag/retrieve.py build \
    && useradd --system --uid 10001 --create-home appuser \
    && chmod -R a-w /app/rag/build

USER 10001:10001

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)"

CMD ["uvicorn", "t_forticheck.api:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "2"]
