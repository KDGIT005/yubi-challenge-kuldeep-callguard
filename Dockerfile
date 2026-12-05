FROM python:3.12.8-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src \
    AUDITOR_OFFLINE=1

WORKDIR /app

COPY requirements.lock /app/requirements.lock
RUN pip install --no-cache-dir --disable-pip-version-check -r /app/requirements.lock

COPY pyproject.toml /app/pyproject.toml
COPY config /app/config
COPY src /app/src
COPY data/sample /app/data/sample
COPY scripts /app/scripts
COPY tests /app/tests

RUN useradd --create-home --shell /bin/sh auditor \
    && mkdir -p /app/output \
    && chown -R auditor:auditor /app

USER auditor

ENTRYPOINT ["python"]
CMD ["-m", "auditor.cli", "audit", "--input", "data/sample/calls.jsonl", "--policy", "config/policy.yaml", "--output", "output/results.jsonl", "--db", "output/audit.db", "--report", "output/report.html", "--workers", "2"]
