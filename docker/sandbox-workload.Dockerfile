FROM alpine:3.20

RUN apk add --no-cache curl jq bind-tools iproute2 && \
    addgroup -S sandbox && \
    adduser -S -G sandbox -h /home/sandbox sandbox

USER sandbox
WORKDIR /home/sandbox

# Sealed workload sits inside scope_sealed + broker_net.
# Target outbound requests use gateway IP (172.30.1.254); public lookups use $RESEARCH_BROKER_URL.
CMD ["sh", "-c", "trap 'exit 0' TERM INT; while true; do sleep 30 & wait $!; done"]
