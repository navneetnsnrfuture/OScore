FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd -u 10001 -m oscore && mkdir -p /data && chown -R oscore:oscore /data /app
COPY --chown=oscore:oscore oscore ./oscore
USER oscore
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 OSCORE_DB=/data/oscore.sqlite
EXPOSE 8000
CMD ["uvicorn","oscore.api:app","--host","0.0.0.0","--port","8000","--workers","1","--no-access-log","--no-proxy-headers","--limit-concurrency","32"]
