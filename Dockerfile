FROM python:3.13-alpine
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 DATABASE_URL=/data/bin-chan.sqlite3
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && adduser -D -H appuser && mkdir -p /data && chown appuser:appuser /data
COPY --chown=appuser:appuser . .
USER appuser
EXPOSE 1972
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:1972/').read()" || exit 1
CMD ["gunicorn", "--bind", "0.0.0.0:1972", "--workers", "2", "--threads", "4", "app:app"]
