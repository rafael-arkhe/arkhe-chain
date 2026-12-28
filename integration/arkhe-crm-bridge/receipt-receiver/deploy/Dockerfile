FROM python:3.12-slim

RUN useradd --system --uid 10001 --create-home --shell /usr/sbin/nologin arkhe \
    && mkdir -p /var/lib/arkhe-receipts \
    && chown -R arkhe:arkhe /var/lib/arkhe-receipts

WORKDIR /opt/arkhe-receipt-receiver
COPY server.py /opt/arkhe-receipt-receiver/server.py
COPY receiver_security.py /opt/arkhe-receipt-receiver/receiver_security.py

USER 10001:10001
EXPOSE 8443

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    ARKHE_RECEIPT_HOST=0.0.0.0 \
    ARKHE_RECEIPT_PORT=8443 \
    ARKHE_RECEIPT_DB_PATH=/var/lib/arkhe-receipts/receipts.sqlite \
    ARKHE_RECEIPT_VAULT_CREDENTIALS_FILE=/run/secrets/vault/oauth-clients.json

HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
  CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8443/readyz', timeout=2).read()"

ENTRYPOINT ["python3", "/opt/arkhe-receipt-receiver/server.py"]
