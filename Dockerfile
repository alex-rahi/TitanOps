# Runtime scanner is copied from an explicit Trivy release; no Docker socket.
FROM aquasec/trivy:0.58.2 AS scanner
FROM python:3.12-slim
COPY --from=scanner /usr/local/bin/trivy /usr/local/bin/trivy
WORKDIR /opt/titanops
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 TITANOPS_DATA=/data HOME=/data
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && groupadd --gid 10001 titanops && useradd --uid 10001 --gid 10001 --home-dir /data --no-create-home titanops && mkdir -p /data && chown -R 10001:10001 /data
COPY app ./app
USER 10001:10001
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s --start-period=20s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=2)"
CMD ["uvicorn","app.main:app","--host","0.0.0.0","--port","8000","--workers","1"]
