# fw-gui.com website

The marketing site for FW-GUI, served at **https://fw-gui.com**. The app's public demo is a separate FW-GUI deployment at **https://demo.fw-gui.com**.

It is a single landing page built with [Hugo](https://gohugo.io) and served by `nginxinc/nginx-unprivileged` on port 8080, behind Nginx Proxy Manager. This directory is self-contained: it has its own Dockerfile (build context `website/`), its own version and its own image. The app's build context excludes it.

## Layout

| Path | What |
|------|------|
| `VERSION` | Site version (separate from the app's `pyproject.toml`), shown in the footer |
| `hugo.toml` | Site settings: URLs (demo, registration, GitHub, images), contact-form settings |
| `data/features.yaml` | Feature cards |
| `data/tour.yaml` | Product tour tabs and thumbnails |
| `data/sections.yaml` | Hero, stats, architecture, security, VyOS table, deploy snippets, demo steps, contact links |
| `layouts/home.html` | The page: one partial per section in `layouts/_partials/` |
| `assets/css/site.css` | All styles. Colour tokens are the app's dark theme (`static/styles.css`) |
| `assets/js/site.js` | Tabs, copy buttons, lightbox, mobile nav, scroll reveal, contact form |
| `assets/js/issue-url.js` | Builds the contact form's GitHub issue URL (pure, unit-tested) |
| `assets/images/` | Screenshots. PNGs are resized to WebP at build time |
| `nginx/default.conf` | Security headers (strict CSP), caching, gzip, `/healthz`, 404 |
| `scripts/smoke.sh` | End-to-end check of a built image |
| `tests/` | `node --test` unit tests |

Most text edits only touch `data/*.yaml`. Text fields there are Markdown, so `` `code` `` works.

## Working on it

Everything runs in Docker, so you don't need Hugo installed locally.

```bash
make serve    # http://localhost:1313, live reload
make test     # contact-form URL tests (needs node)
make smoke    # build the image, run it, check health, headers, 404, assets
make run      # the built image on http://localhost:8088
```

**Rules the CSP enforces.** No inline `<script>`, no `<style>` blocks and no `style=""` attributes; put styles in `site.css` and behaviour in `site.js`. The only external target is the contact form's `form-action https://github.com`. `make serve` sends the same CSP, so a violation shows up in the browser console straight away. The smoke test fails on inline code too.

## Contact form

There is no backend. On submit, `site.js` opens
`https://github.com/ibehren1/fw-gui/issues/new?template=website-contact.md&title=…&body=…` in a new tab. The visitor checks it and submits it with their own GitHub account. The `website` label comes from the frontmatter of `.github/ISSUE_TEMPLATE/website-contact.md`, because GitHub only honours a `labels` URL parameter for people with triage rights. Long messages are shortened so the URL stays under `issueURLMax` (8000) characters, and the visitor is told to paste the rest.

## Versioning and releases

- The version lives in `VERSION`. The user sets x and y; every commit that touches only `website/` bumps z by one. App changes bump the app version instead (see the repo's CLAUDE.md).
- **Pull requests** that touch `website/` run `.github/workflows/website-ci.yml`. It runs the unit tests and the smoke test, then pushes `ghcr.io/ibehren1/fw-gui-website:dev-{VERSION}` and `dev-latest`. Pushes happen only for branches of this repository.
- **Master**: `.github/workflows/website-publish.yml` runs when `website/` changes. If the tag `website-v{VERSION}` doesn't exist yet, it tests, builds amd64 and arm64, pushes `{VERSION}` and `latest`, then creates the tag. It never creates a GitHub Release, so the app's releases are unaffected.

## Deploying

See `docker-compose.yml`. Run the container on the network Nginx Proxy Manager uses, then add a proxy host for `fw-gui.com` pointing at `http://fw-gui-website:8080`, with TLS (and HSTS) turned on in NPM. The container works read-only, with all capabilities dropped.
