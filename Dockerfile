FROM cgr.dev/chainguard/python:latest-dev@sha256:8aa291043c782ef184f3a7a1a68ce5c61f39d9e5b6d260d5dcb811a67c45e4b4 AS builder

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /build
RUN python -m venv --without-pip /build/venv \
 && mkdir -p /build/data /build/bin
COPY requirements.txt .
RUN pip --python /build/venv/bin/python install --no-cache-dir -r requirements.txt
COPY cert_broker ./cert_broker
RUN printf '#!/venv/bin/python\nimport sys\nsys.path.insert(0, "/app")\nfrom cert_broker.admin import main\nraise SystemExit(main())\n' \
	> /build/bin/broker-admin \
 && chmod 755 /build/bin/broker-admin

FROM cgr.dev/chainguard/python:latest@sha256:b91f343e7b7d70766c787f70eec6c569cbe41113381e04fe40477ed2afd86632

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 DATA_DIR=/data \
    PATH="/app/bin:/venv/bin:$PATH"
WORKDIR /app
COPY --from=builder /build/cert_broker ./cert_broker
COPY --from=builder /build/bin ./bin
COPY --from=builder /build/venv /venv
COPY --from=builder --chown=65532:65532 /build/data /data

VOLUME ["/data"]
EXPOSE 8443
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
  CMD ["/venv/bin/python", "-m", "cert_broker.probe"]
ENTRYPOINT ["/venv/bin/python"]
CMD ["-m", "cert_broker.server"]
