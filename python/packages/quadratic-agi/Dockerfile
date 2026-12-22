FROM python:3.11-slim

RUN adduser --disabled-password --gecos "" arkhe

WORKDIR /app

COPY . .

RUN pip install --no-cache-dir -e ".[dev]" \
    && chown -R arkhe:arkhe /app

USER arkhe

CMD ["quadratic-agi", "--help"]
