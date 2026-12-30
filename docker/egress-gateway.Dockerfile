FROM alpine:3.20

# busybox-extras provides a tiny httpd for the optional status endpoint (Kubernetes cells).
RUN apk add --no-cache nftables iproute2 coreutils jq openssl busybox-extras

RUN mkdir -p /etc/artrekha/policy /etc/artrekha/keys /var/run/artrekha
COPY docker/egress-gateway/base.nft /etc/artrekha/base.nft
COPY docker/egress-gateway/apply-policy.sh /usr/local/bin/apply-policy.sh

RUN sed -i 's/\r$//' /etc/artrekha/base.nft /usr/local/bin/apply-policy.sh && \
    chmod 0755 /usr/local/bin/apply-policy.sh && \
    chmod 0644 /etc/artrekha/base.nft

ENTRYPOINT ["/usr/local/bin/apply-policy.sh"]
