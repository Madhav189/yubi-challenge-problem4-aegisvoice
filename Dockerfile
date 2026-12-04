FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends make \
    && rm -rf /var/lib/apt/lists/*

COPY pyproject.toml ./
RUN pip install --no-cache-dir \
    pydantic==2.13.4 \
    numpy==2.2.4 \
    rich==15.0.0 \
    pytest==8.3.5 \
    hypothesis==6.131.0

COPY src/ ./src/
COPY tests/ ./tests/
COPY data/ ./data/
COPY scripts/ ./scripts/
COPY Makefile README.md SUBMISSION.md ./

ENTRYPOINT ["make", "run"]
