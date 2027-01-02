FROM python:3.11-alpine

ARG SPIDERFOOT_COMMIT=0f815a203afebf05c98b605dba5cf0475a0ee5fd

RUN apk add --no-cache git gcc musl-dev libffi-dev openssl-dev libxml2-dev libxslt-dev && \
    addgroup -S -g 10001 spiderfoot && \
    adduser -S -u 10001 -G spiderfoot -h /home/spiderfoot spiderfoot && \
    git clone https://github.com/smicallef/spiderfoot.git /opt/spiderfoot && \
    cd /opt/spiderfoot && \
    git checkout "${SPIDERFOOT_COMMIT}" && \
    pip install --no-cache-dir -r requirements.txt && \
    apk del git gcc musl-dev

RUN mkdir -p /var/lib/spiderfoot && chown -R spiderfoot:spiderfoot /var/lib/spiderfoot /opt/spiderfoot

# Fail-closed entrypoint: refuses to serve unauthenticated; creates passwd once from env.
COPY docker/spiderfoot/start-spiderfoot.sh /usr/local/bin/start-spiderfoot.sh
RUN sed -i 's/\r$//' /usr/local/bin/start-spiderfoot.sh && chmod 0755 /usr/local/bin/start-spiderfoot.sh

USER spiderfoot
# Keep every writable path on the data volume: the root filesystem is read-only.
ENV SPIDERFOOT_DATA=/var/lib/spiderfoot \
    SPIDERFOOT_LOGS=/var/lib/spiderfoot/logs \
    SPIDERFOOT_CACHE=/var/lib/spiderfoot/cache \
    HOME=/var/lib/spiderfoot
EXPOSE 5001

ENTRYPOINT ["/usr/local/bin/start-spiderfoot.sh"]
