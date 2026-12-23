FROM python:3.11-slim

RUN useradd --system --uid 10001 --create-home --shell /usr/sbin/nologin witness \
    && pip install --no-cache-dir cryptography==44.0.0

WORKDIR /opt/testied-witness
COPY tools/tlog_witness_protocol.py tools/witness_node_server.py /opt/testied-witness/tools/
RUN mkdir -p /var/lib/testied-witness && chown -R witness:witness /opt/testied-witness /var/lib/testied-witness

USER witness
EXPOSE 8787

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8787/healthz', timeout=3)" || exit 1

ENTRYPOINT ["python3", "/opt/testied-witness/tools/witness_node_server.py"]
CMD ["--host", "0.0.0.0", "--port", "8787", "--db", "/var/lib/testied-witness/witness.sqlite3", "--key", "/var/lib/testied-witness/witness_ed25519.pem"]
