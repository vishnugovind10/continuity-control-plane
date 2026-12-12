FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN python -m pip install --no-cache-dir --no-compile . \
    && groupadd --system --gid 10001 continuity \
    && useradd --system --uid 10001 --gid continuity --no-create-home continuity \
    && mkdir /data \
    && chown continuity:continuity /data

USER 10001:10001
EXPOSE 8000
CMD ["sh", "-c", "umask 077 && exec uvicorn continuity.api:app --host 0.0.0.0 --port 8000 --proxy-headers"]
