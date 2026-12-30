# syntax=docker/dockerfile:1

FROM python:3.12-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /build
COPY requirements.txt ./
RUN pip install --no-cache-dir --prefix=/install -r requirements.txt


FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    APP_ENV=development \
    STATE_BACKEND=sqlite \
    LLM_MODE=local \
    SQLITE_DB_PATH=/app/data/qa_agent_lab.db

WORKDIR /app

COPY --from=builder /install /usr/local
COPY domain ./domain
COPY application ./application
COPY infrastructure ./infrastructure
COPY presentation ./presentation
COPY docs ./docs
COPY evals ./evals

RUN useradd --create-home --shell /bin/bash appuser \
    && mkdir -p /app/data \
    && chown -R appuser:appuser /app

USER appuser

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=3)" || exit 1

CMD ["uvicorn", "presentation.api:app", "--host", "0.0.0.0", "--port", "8000"]
