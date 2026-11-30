// Confirm before submitting: a button or link with data-confirm="message"
// asks first and is cancelled unless the user agrees.
//
// The message lives in a plain HTML attribute rather than an onclick handler
// so that names in it (chains, groups, snapshots...) are only ever text. In an
// onclick string the browser decodes &#39; back to ' before running the
// JavaScript, so HTML escaping alone let a crafted name inject script.
// Line breaks are written as &#10; in the attribute.
document.addEventListener("click", function (event) {
    var el = event.target.closest("[data-confirm]");
    if (el && !window.confirm(el.getAttribute("data-confirm"))) {
        event.preventDefault();
        event.stopImmediatePropagation();
    }
}, true);
