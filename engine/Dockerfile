FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    libpcap-dev \
    iptables \
    iproute2 \
    tcpdump \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r requirements.txt

COPY netsentinel /app/netsentinel
COPY ml_artifacts /app/ml_artifacts
COPY pcaps /app/pcaps
COPY tests /app/tests

ENV PYTHONUNBUFFERED=1
EXPOSE 8000
CMD ["uvicorn", "netsentinel.api.main:app", "--host", "0.0.0.0", "--port", "8000"]
