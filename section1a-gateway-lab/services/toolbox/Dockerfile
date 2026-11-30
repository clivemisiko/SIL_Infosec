# Helper container on the lab's internal network: gets tokens from Keycloak
# and runs the end-to-end demo through the WAF, exactly like an outside client.
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
RUN pip install "httpx>=0.28,<1"
WORKDIR /toolbox
COPY *.py ./
RUN useradd --uid 10001 --no-create-home appuser
USER 10001
ENTRYPOINT ["python"]
CMD ["demo.py"]
