/*
 * fw-gui.com page behaviour: copy buttons, tabs, lightbox, mobile nav,
 * scroll reveal and the contact form. No inline JS anywhere (strict CSP).
 */
(function () {
  "use strict";

  var $ = function (sel, el) { return (el || document).querySelector(sel); };
  var $$ = function (sel, el) { return Array.prototype.slice.call((el || document).querySelectorAll(sel)); };

  document.documentElement.classList.add("js");

  // Copy buttons: data-copy="#id" copies that element; data-copy-active copies
  // the visible tab panel of the surrounding .term.
  $$(".copy").forEach(function (b) {
    b.addEventListener("click", function () {
      var src = b.hasAttribute("data-copy-active")
        ? $("[role=tabpanel]:not([hidden]) pre", b.closest(".term"))
        : $(b.getAttribute("data-copy"));
      if (!src || !navigator.clipboard) return;
      navigator.clipboard.writeText(src.innerText.trim()).then(function () {
        var label = b.textContent;
        b.textContent = "Copied";
        b.classList.add("done");
        setTimeout(function () { b.textContent = label; b.classList.remove("done"); }, 1600);
      });
    });
  });

  // Tabs (WAI-ARIA tabs pattern, arrow keys move between tabs).
  $$("[role=tablist]").forEach(function (list) {
    var tabs = $$("[role=tab]", list);
    function select(t) {
      tabs.forEach(function (o) {
        var on = o === t;
        o.setAttribute("aria-selected", on ? "true" : "false");
        o.tabIndex = on ? 0 : -1;
        var p = document.getElementById(o.getAttribute("aria-controls"));
        if (p) p.hidden = !on;
      });
    }
    tabs.forEach(function (t) { t.addEventListener("click", function () { select(t); }); });
    list.addEventListener("keydown", function (e) {
      var i = tabs.indexOf(document.activeElement);
      if (i < 0) return;
      var n = e.key === "ArrowRight" ? (i + 1) % tabs.length
            : e.key === "ArrowLeft" ? (i - 1 + tabs.length) % tabs.length
            : e.key === "Home" ? 0 : e.key === "End" ? tabs.length - 1 : -1;
      if (n >= 0) { e.preventDefault(); tabs[n].focus(); select(tabs[n]); }
    });
  });

  // Lightbox for screenshots. Opening it adds a history entry, so the
  // browser's Back button closes it instead of leaving the site; closing it
  // any other way (Close, Esc, a click) steps back over that entry too.
  var lb = $("#lightbox");
  if (lb) {
    var lbImg = $("img", lb), lbTitle = $("#lightbox-title"), lastFocus = null, pushed = false, hideTimer = null;
    var reduceMotion = window.matchMedia && matchMedia("(prefers-reduced-motion: reduce)").matches;
    var show = function (src, alt) {
      clearTimeout(hideTimer);
      lastFocus = document.activeElement;
      lbImg.src = src; lbImg.alt = alt || ""; lbTitle.textContent = alt || "Screenshot";
      lb.hidden = false;
      document.body.classList.add("noscroll");
      // Next frame, so the open transition runs from the hidden state.
      requestAnimationFrame(function () { lb.classList.add("show"); });
      $(".lb-close", lb).focus();
      if (window.history && history.pushState) {
        history.pushState({ fwLightbox: true }, "");
        pushed = true;
      }
    };
    var hide = function () {
      if (lb.hidden) return;
      lb.classList.remove("show");
      document.body.classList.remove("noscroll");
      var done = function () { lb.hidden = true; lbImg.removeAttribute("src"); };
      if (reduceMotion) done(); else hideTimer = setTimeout(done, 160);
      if (lastFocus) lastFocus.focus();
    };
    // Close, Esc or a click: step back over our history entry; the popstate
    // handler then hides the overlay.
    var close = function () {
      if (pushed && history.state && history.state.fwLightbox) history.back();
      else hide();
    };
    window.addEventListener("popstate", function () { pushed = false; hide(); });
    $$("[data-full]").forEach(function (el) {
      el.addEventListener("click", function () { show(el.getAttribute("data-full"), el.getAttribute("data-alt")); });
    });
    lb.addEventListener("click", close);
    document.addEventListener("keydown", function (e) { if (e.key === "Escape" && !lb.hidden) close(); });
  }

  // Mobile nav.
  var tog = $(".nav-toggle"), links = $("#navlinks");
  if (tog && links) {
    tog.addEventListener("click", function () {
      var o = links.classList.toggle("open");
      tog.setAttribute("aria-expanded", o ? "true" : "false");
    });
    links.addEventListener("click", function (e) {
      if (e.target.tagName === "A") { links.classList.remove("open"); tog.setAttribute("aria-expanded", "false"); }
    });
  }

  // Highlight the nav link for the section in view.
  if ("IntersectionObserver" in window && links) {
    var navMap = {};
    $$("a[href^='#']", links).forEach(function (a) { navMap[a.getAttribute("href").slice(1)] = a; });
    var spy = new IntersectionObserver(function (es) {
      es.forEach(function (e) {
        var a = navMap[e.target.id];
        if (a && e.isIntersecting) {
          $$("a.active", links).forEach(function (x) { x.classList.remove("active"); });
          a.classList.add("active");
        }
      });
    }, { rootMargin: "-45% 0px -50% 0px" });
    Object.keys(navMap).forEach(function (id) { var s = document.getElementById(id); if (s) spy.observe(s); });
  }

  // Reveal on scroll (content is visible without JS: .reveal only hides under html.js).
  var reduce = window.matchMedia && matchMedia("(prefers-reduced-motion: reduce)").matches;
  // SMIL packets in the hero diagram ignore the CSS media query; pause them.
  var flow = document.getElementById("hero-flow");
  if (reduce && flow && flow.pauseAnimations) flow.pauseAnimations();
  if ("IntersectionObserver" in window && !reduce) {
    var io = new IntersectionObserver(function (es) {
      es.forEach(function (e) { if (e.isIntersecting) { e.target.classList.add("in"); io.unobserve(e.target); } });
    }, { rootMargin: "0px 0px -8% 0px" });
    $$(".reveal").forEach(function (el) { io.observe(el); });
  } else {
    $$(".reveal").forEach(function (el) { el.classList.add("in"); });
  }

  // Contact form: open a prefilled GitHub issue. Without JS the form's own
  // action (a GET to the new-issue page) still works.
  var f = $("#contact-form");
  if (f && window.fwguiIssueURL) {
    var msg = f.elements.message, count = $("#contact-count"), status = $("#contact-status");
    msg.addEventListener("input", function () { count.textContent = msg.value.length; });
    f.addEventListener("submit", function (e) {
      e.preventDefault();
      if (!f.reportValidity()) return;
      var res = window.fwguiIssueURL(
        { repo: f.getAttribute("data-repo"), template: f.getAttribute("data-template"), max: +f.getAttribute("data-max") },
        {
          topic: (f.querySelector("input[name=topic]:checked") || {}).value,
          subject: f.elements.subject.value,
          name: f.elements.name.value,
          version: f.elements.version.value,
          message: msg.value
        }
      );
      // Not the "noopener" feature: with it window.open always returns null,
      // and then a blocked popup can't be told apart from an opened one.
      var w = window.open(res.url, "_blank");
      if (w) w.opener = null;
      status.hidden = false;
      status.textContent = (w === null ? "Your browser blocked the new tab. " : "Opened GitHub in a new tab. ") +
        (res.shortened ? "The message was shortened to fit in a link; paste the rest on GitHub. " : "") +
        "Review it there and press Create.";
      if (w === null) {
        var a = document.createElement("a");
        a.href = res.url; a.target = "_blank"; a.rel = "noopener"; a.textContent = "Open the issue";
        status.appendChild(document.createTextNode(" "));
        status.appendChild(a);
      }
    });
  }
})();
