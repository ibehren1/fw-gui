// node --test tests/   (from website/)
import { test } from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const issueURL = require("../assets/js/issue-url.js");

const OPTS = { repo: "ibehren1/fw-gui", template: "website-contact.md", max: 8000 };

const parse = (url) => new URL(url);

test("builds a new-issue URL with template, title and body", () => {
  const { url, shortened } = issueURL(OPTS, {
    topic: "Bug", subject: "Push fails", name: "Sam", version: "4.4.14",
    message: "It broke & stuff #1 100%",
  });
  const u = parse(url);
  assert.equal(u.origin + u.pathname, "https://github.com/ibehren1/fw-gui/issues/new");
  assert.equal(u.searchParams.get("template"), "website-contact.md");
  assert.equal(u.searchParams.get("title"), "[Bug] Push fails");
  const body = u.searchParams.get("body");
  assert.match(body, /\*\*Topic:\*\* Bug/);
  assert.match(body, /\*\*From:\*\* Sam/);
  assert.match(body, /\*\*FW-GUI version:\*\* 4\.4\.14/);
  assert.match(body, /It broke & stuff #1 100%/);
  assert.match(body, /Sent from the contact form on fw-gui\.com/);
  assert.equal(shortened, false);
});

test("never sends a labels parameter (needs triage rights)", () => {
  const { url } = issueURL(OPTS, { topic: "Feature request", subject: "x", message: "y" });
  assert.equal(parse(url).searchParams.has("labels"), false);
});

test("omits optional fields that are blank", () => {
  const { url } = issueURL(OPTS, { topic: "Question", subject: "Hi", name: "  ", version: "", message: "Q" });
  const body = parse(url).searchParams.get("body");
  assert.doesNotMatch(body, /From:/);
  assert.doesNotMatch(body, /FW-GUI version:/);
});

test("shortens long messages to fit the limit, with a note", () => {
  const message = "ü€ & = ?".repeat(2000); // encodes to several bytes per char
  const { url, shortened } = issueURL(OPTS, { topic: "Other", subject: "Long", message });
  assert.ok(url.length <= 8000, `url is ${url.length}`);
  assert.equal(shortened, true);
  const body = parse(url).searchParams.get("body"); // still decodes cleanly
  assert.match(body, /Message shortened/);
});
