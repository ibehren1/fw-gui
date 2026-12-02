# fw-gui.com marketing website. Build context: website/
#
# Stage 1 renders the Hugo site to static files; stage 2 serves them with
# nginx as an unprivileged user on port 8080 (behind Nginx Proxy Manager,
# which terminates TLS). Both images are pinned; raise them deliberately.

FROM ghcr.io/gohugoio/hugo:v0.171.0 AS build
WORKDIR /project
COPY --chown=hugo:hugo . .
# --panicOnWarning: a missing data key or image fails the build instead of
# shipping a page with a hole in it.
RUN hugo --minify --gc --panicOnWarning --destination /tmp/public

FROM nginxinc/nginx-unprivileged:1.30-alpine
LABEL org.opencontainers.image.title="fw-gui-website" \
      org.opencontainers.image.description="fw-gui.com marketing website" \
      org.opencontainers.image.authors="isaac@behrenshome.com" \
      org.opencontainers.image.source="https://github.com/ibehren1/fw-gui"

COPY nginx/default.conf /etc/nginx/conf.d/default.conf
COPY --from=build /tmp/public /usr/share/nginx/html

USER nginx
EXPOSE 8080/tcp
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD wget -q -O /dev/null http://127.0.0.1:8080/healthz || exit 1
