FROM alpine:3.20

RUN apk add --no-cache dnsmasq coreutils && \
    mkdir -p /etc/artrekha/policy

COPY docker/scoped-dns/start-dns.sh /usr/local/bin/start-dns.sh
RUN sed -i 's/\r$//' /usr/local/bin/start-dns.sh && chmod 0755 /usr/local/bin/start-dns.sh

EXPOSE 53/udp 53/tcp
ENTRYPOINT ["/usr/local/bin/start-dns.sh"]
