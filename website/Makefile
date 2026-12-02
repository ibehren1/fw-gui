# fw-gui.com marketing website. Everything runs in Docker; no local Hugo needed.
#
#   make serve   live-reload dev server on http://localhost:1313
#   make build   render to ./public (what the image serves)
#   make test    unit tests for the contact form's issue URL (node)
#   make image   build the container image fw-gui-website:$(VERSION)
#   make smoke   run the image and check it end to end
#   make run     run the image on http://localhost:8088

SHELL   := /usr/bin/env bash -euo pipefail -c
VERSION := $(shell cat VERSION)
HUGO    := ghcr.io/gohugoio/hugo:v0.171.0
IMAGE   ?= fw-gui-website:$(VERSION)
PORT    ?= 8088

.PHONY: serve build test image smoke run clean

serve:
	docker run --rm -it -p 1313:1313 -v "$(CURDIR)":/project $(HUGO) \
		server --bind 0.0.0.0 --port 1313 --disableFastRender

build:
	docker run --rm -v "$(CURDIR)":/project $(HUGO) --minify --gc --panicOnWarning

test:
	node --test tests/*.test.mjs

image:
	docker build -t $(IMAGE) .

smoke: image
	./scripts/smoke.sh $(IMAGE)

run: image
	docker run --rm -p $(PORT):8080 $(IMAGE)

clean:
	rm -rf public resources .hugo_build.lock
