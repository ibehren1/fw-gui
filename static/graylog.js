// Graylog settings and Logs pages.
//
// - Settings: show the CA certificate box only for the custom-CA TLS mode;
//   a "Use" button in the connection test fills in the syslog source.
// - Logs: show each <time data-local-time> (ISO 8601 UTC from Graylog) in the
//   browser's local time zone; the UTC value stays in the tooltip.
(function () {
    var ca = document.getElementById("graylog-ca");
    document.querySelectorAll("[data-graylog-tls]").forEach(function (radio) {
        radio.addEventListener("change", function () {
            if (ca) ca.hidden = radio.value !== "ca" || !radio.checked;
        });
    });

    document.addEventListener("click", function (event) {
        var button = event.target.closest("[data-fill-source]");
        if (!button) return;
        var input = document.getElementById("source");
        if (input) {
            input.value = button.getAttribute("data-fill-source");
            input.focus();
        }
    });

    function pad(n) { return (n < 10 ? "0" : "") + n; }
    document.querySelectorAll("time[data-local-time]").forEach(function (el) {
        var when = new Date(el.getAttribute("datetime"));
        if (isNaN(when.getTime())) return;
        el.title = el.getAttribute("datetime");
        el.textContent = when.getFullYear() + "-" + pad(when.getMonth() + 1) + "-" + pad(when.getDate()) +
            " " + pad(when.getHours()) + ":" + pad(when.getMinutes()) + ":" + pad(when.getSeconds());
    });
})();
