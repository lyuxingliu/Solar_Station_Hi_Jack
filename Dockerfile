FROM python:3.12-slim

ARG TZ=Asia/Taipei
ENV TZ=${TZ} \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY requirements.txt /tmp/requirements.txt

# hadolint ignore=DL3008
RUN apt-get update \
    && apt-get install -y --no-install-recommends iputils-ping \
    && rm -rf /var/lib/apt/lists/* \
    && ln -snf /usr/share/zoneinfo/${TZ} /etc/localtime && echo "${TZ}" > /etc/timezone \
    && groupadd -g 1000 solar \
    && useradd -u 1000 -g 1000 -m -s /bin/bash solar \
    && mkdir -p /opt/solar_web \
    && chown 1000:1000 /opt/solar_web \
    && pip install --no-cache-dir -r /tmp/requirements.txt \
    && rm -f /tmp/requirements.txt

WORKDIR /opt/solar_web

COPY --chown=1000:1000 app.py requirements.txt config.example.json ./
COPY --chown=1000:1000 solar_app/ ./solar_app/
COPY --chown=1000:1000 i18n/ ./i18n/
COPY --chown=1000:1000 static/ ./static/
COPY --chown=1000:1000 templates/ ./templates/

USER solar

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/manifest.json', timeout=3).read()"]

CMD ["python", "/opt/solar_web/app.py"]
