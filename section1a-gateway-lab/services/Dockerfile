# One image recipe for every lab service: docker compose passes SERVICE.
FROM python:3.12-slim

ARG SERVICE
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    SERVICE_NAME=${SERVICE}

WORKDIR /srv
COPY ${SERVICE}/requirements.txt .
RUN pip install -r requirements.txt

COPY common/sil_common ./sil_common
COPY ${SERVICE}/app ./app

# Unprivileged user; /var/log/sil is where audit events go for the SIEM.
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin appuser \
 && mkdir -p /var/log/sil && chown appuser /var/log/sil
USER 10001

EXPOSE 8000
HEALTHCHECK --interval=10s --timeout=3s --start-period=20s --retries=6 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2)"
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-server-header"]
