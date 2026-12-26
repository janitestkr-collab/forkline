# Lean Tier-2 Stateless Control Broker image (`forkline-broker`)
# Deploy ONLY when Tier-1 custom_api hairpinning is blocked (build context MUST be ./broker):
#   fly deploy ./broker --config broker/fly.toml -a "forkline-broker-${FLY_ORG}" --ha=false
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8080

WORKDIR /app

RUN pip install --no-cache-dir \
    fastapi>=0.115.0 \
    uvicorn>=0.32.0 \
    httpx>=0.28.0 \
    pydantic>=2.10.0

RUN useradd --create-home --shell /usr/sbin/nologin broker \
    && mkdir -p /app/broker

COPY app.py /app/broker/app.py
RUN printf '' > /app/broker/__init__.py && chown -R broker:broker /app

USER broker
EXPOSE 8080

CMD ["uvicorn", "broker.app:app", "--host", "0.0.0.0", "--port", "8080"]
