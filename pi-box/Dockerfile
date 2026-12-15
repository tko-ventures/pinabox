FROM node:24-alpine

RUN apk add --no-cache bash git curl ripgrep python3 \
    && npm install -g @earendil-works/pi-coding-agent@1.10.0 \
    && npm cache clean --force

RUN addgroup -g 10001 pi \
    && adduser -D -u 10001 -G pi -h /home/pi pi \
    && mkdir -p /sandbox/work /home/pi/.pi/agent/extensions /etc/openshell /opt/workspace-seed \
    && chown -R pi:pi /sandbox /home/pi

COPY workspace-seed /opt/workspace-seed
COPY entrypoint.sh /usr/local/bin/pi-box-entrypoint
RUN chmod +x /usr/local/bin/pi-box-entrypoint

USER pi
WORKDIR /sandbox/work
ENTRYPOINT ["/usr/local/bin/pi-box-entrypoint"]
CMD ["sleep", "infinity"]
