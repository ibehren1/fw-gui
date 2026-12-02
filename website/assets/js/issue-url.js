/*
 * Builds the prefilled GitHub "new issue" URL for the contact form.
 * Pure (no DOM), so tests/issue-url.test.mjs can run it under node.
 *
 * The website label comes from the issue template's frontmatter, not a
 * `labels` parameter: GitHub only honours that parameter for people with
 * triage rights on the repository.
 */
(function (root) {
  "use strict";

  var NOTE = "\n\n_(Message shortened to fit in a link; please paste the rest.)_";

  function issueURL(opts, fields) {
    var topic = (fields.topic || "Question").trim();
    var subject = (fields.subject || "").trim();
    var name = (fields.name || "").trim();
    var version = (fields.version || "").trim();
    var message = (fields.message || "").trim();
    var max = opts.max || 8000;

    var head = ["**Topic:** " + topic];
    if (name) head.push("**From:** " + name);
    if (version) head.push("**FW-GUI version:** " + version);
    var tail = "\n\n---\n_Sent from the contact form on fw-gui.com_";

    function build(text) {
      var q = new URLSearchParams();
      q.set("template", opts.template);
      q.set("title", "[" + topic + "] " + subject);
      q.set("body", head.join("\n") + "\n\n" + text + tail);
      return "https://github.com/" + opts.repo + "/issues/new?" + q.toString();
    }

    // Shorten the message (whole characters, so never inside an escape)
    // until the URL fits.
    var url = build(message);
    var text = message;
    while (url.length > max && text.length > 0) {
      text = text.slice(0, Math.floor(text.length * 0.9));
      url = build(text + NOTE);
    }
    return { url: url, shortened: text.length < message.length };
  }

  root.fwguiIssueURL = issueURL;
  if (typeof module === "object" && module.exports) module.exports = issueURL;
})(typeof window !== "undefined" ? window : globalThis);
