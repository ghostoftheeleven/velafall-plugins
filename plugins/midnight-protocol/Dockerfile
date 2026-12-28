# Midnight Protocol 2.0 — собственный образ.
# ВАЖНО: старые версии Dementia Panel монтируют /app/app.py поверх контейнера,
# поэтому весь код живёт в /srv/midnight и никогда не использует /app.
FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76

# libzbar0 — декодирование QR-кодов (quishing) во вложениях писем
RUN apt-get update \
    && apt-get install -y --no-install-recommends libzbar0 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /srv/midnight

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY midnight/ ./midnight/

# Контейнер запускается с --read-only --tmpfs /tmp:rw,noexec,nosuid,size=128m:
# приложение ничего не пишет на диск, вся обработка в памяти.
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PORT=8091

EXPOSE 8091

USER 65534:65534

CMD ["sh", "-c", "exec python -m uvicorn midnight.server:app --host 0.0.0.0 --port ${PORT:-8091}"]
