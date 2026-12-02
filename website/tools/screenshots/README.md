# Website screenshots

The app screenshots in `assets/images/screens/` come from a local FW-GUI seeded with **edge-fw-01**, a fictional configuration (`edge-fw-01.json`, a VyOS `show configuration json` document). It uses only documentation and private address ranges (203.0.113.0/24, 198.51.100.0/24, 192.0.2.0/24, 2001:db8::/32, RFC 1918), so nothing from a real network ever ends up on the public site.

To refresh them after a UI change:

```bash
# 1. Run FW-GUI against a throwaway database. The proxy settings point
#    telemetry at a dead port, so the run sends nothing.
MONGODB_DATABASE=fwgui_website_screens FLASK_ENV=Production \
  HTTPS_PROXY=http://127.0.0.1:9 NO_PROXY=127.0.0.1,localhost \
  APP_SECRET_KEY=$(openssl rand -hex 16) SESSION_COOKIE_SECURE=False \
  uv run python app.py

# 2. Start with an empty fwgui_website_screens database (drop it if it is
#    left over from a previous run), then seed it: this registers an account,
#    imports edge-fw-01, sets interface types, adds a Quick start config,
#    snapshots and a fictional hostname.
python3 -I website/tools/screenshots/seed.py http://127.0.0.1:8080 demo 'any-password' > /tmp/cookies.json

# 3. Capture: headless Chrome over DevTools (port 9471), 1440x900 @2x.
node website/tools/screenshots/capture.mjs http://127.0.0.1:8080 /tmp/cookies.json /tmp/shots

# 4. Copy the ones the site uses, smaller:
for f in chains visualize-flow visualize-zones visualize-refs visualize-sankey set-merge \
         import-report start filters groups interfaces push; do
  pngquant --quality 85-98 --speed 1 --strip --force \
    --output website/assets/images/screens/$f.png /tmp/shots/$f.png
done
```

Hugo resizes them to WebP at build time. Which image goes where is set in `data/tour.yaml`, `layouts/_partials/hero.html` and `layouts/baseof.html` (the social preview).
