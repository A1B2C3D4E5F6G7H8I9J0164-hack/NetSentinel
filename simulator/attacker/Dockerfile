FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    hping3 \
    nmap \
    iputils-ping \
    dnsutils \
    tcpdump \
    libpcap-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
RUN pip install --no-cache-dir scapy fastapi uvicorn pydantic

COPY attack_runner.py /app/attack_runner.py

EXPOSE 9000
CMD ["uvicorn", "attack_runner:app", "--host", "0.0.0.0", "--port", "9000"]
