# proof-proxy — demonstration capture-and-forward proxy (stdlib only).
FROM python:3.12-slim

WORKDIR /app
COPY proof_proxy.py .

# In a container, listen on all interfaces so other Compose services can reach it.
ENV PROOF_HOST=0.0.0.0 \
    PROOF_PORT=8899 \
    PROOF_CAPTURE_DIR=/app/captures

EXPOSE 8899
VOLUME ["/app/captures"]

CMD ["python", "proof_proxy.py"]
