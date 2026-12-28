FROM python:3.11-slim-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends build-essential libssl-dev libffi-dev libpcap-dev libjpeg-dev zlib1g-dev \
    && pip install --no-cache-dir opencanary==0.9.10 \
    && rm -rf /var/lib/apt/lists/*
COPY run.py /run.py
RUN mkdir -p /etc/opencanaryd && chown 999:999 /etc/opencanaryd
WORKDIR /etc/opencanaryd
USER 999:999
CMD ["python", "/run.py"]
