FROM python:3.12-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY artexpot/ ./artexpot/
COPY run.py config.example.json ./

# Persist canary tokens + logs on a volume so detection survives restarts.
VOLUME ["/app/data"]
ENV ARTEXPOT_HOST=0.0.0.0 ARTEXPOT_PORT=8080
EXPOSE 8080

# Run as non-root.
RUN useradd -m -u 10001 pot && mkdir -p /app/data && chown -R pot /app/data
USER pot

CMD ["python", "run.py"]
