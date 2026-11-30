"""
Graylog REST client for the Logs page.

Talks to Graylog 5.x-7.x over its HTTP API with an access token (HTTP basic
``<token>:token``). Only one search endpoint is used, part of the current
Views API (the legacy ``/api/search/universal/*`` endpoints are deprecated
and partly removed in 7.x):

- ``POST /api/views/search/sync`` with one count-only ``pivot`` search type
  per query, giving hit counts for the whole time window;
- the same call with a ``messages`` search type (newest first, ``limit``)
  for a capped sample of the raw messages. The CSV export
  (``/api/views/search/messages``) is not used: it returns oldest first with
  no sort option and, on 7.2, ignores ``limit``.

Only core fields are asked for (``timestamp``, ``source``, ``message``), so
no extractor or pipeline is needed on the Graylog side.

Every failure is raised as ``GraylogError`` with a message safe to show the
user: the token never appears in it, and it is never logged here.
"""

import os
import tempfile
from contextlib import contextmanager
from urllib.parse import urlsplit

import requests

TIMEOUT = (5, 20)  # connect, read (seconds)
COUNT_BATCH = 50  # search types per search/sync request
TLS_MODES = ("verify", "insecure", "ca")

# Messages that look like a VyOS firewall log line: a kernel line with an
# "[ipv4-NAM-...", "[ipv6-INP-..." etc. prefix (matched as phrases, since
# Graylog's analyzer splits on "-").
FIREWALL_LINE_QUERY = "message:kernel AND (" + " OR ".join(
    f'message:"{family} {hook}"'
    for family in ("ipv4", "ipv6")
    for hook in ("NAM", "INP", "FWD", "OUT")
) + ")"


class GraylogError(Exception):
    """A Graylog call failed; ``str(error)`` is safe to show the user."""


def normalize_url(url):
    """
    Validate a Graylog base URL and return it without a trailing slash.

    Raises:
        GraylogError: not http(s), no host, or carries credentials, a query
        or a fragment.
    """
    url = (url or "").strip()
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise GraylogError("Graylog URL must start with http:// or https:// and name a host.")
    if parts.username or parts.password or parts.query or parts.fragment:
        raise GraylogError("Graylog URL must not contain credentials, a query or a fragment.")
    try:
        parts.port
    except ValueError:
        raise GraylogError("Graylog URL has an invalid port.") from None
    return url.rstrip("/")


def quote_phrase(value):
    """A Lucene phrase: ``"value"`` with backslashes and quotes escaped."""
    escaped = str(value).replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


class GraylogClient:
    """
    One Graylog instance.

    Args:
        url: base URL, e.g. ``https://graylog.example.com`` (a path prefix is
            kept for an instance behind a reverse proxy).
        token: Graylog access token.
        tls: ``verify`` (system CAs), ``insecure`` (no certificate check) or
            ``ca`` (check against ``ca_pem``).
        ca_pem: PEM CA bundle for ``tls="ca"``.
        session: a ``requests.Session``-like object (tests inject one).
    """

    def __init__(self, url, token, tls="verify", ca_pem="", session=None, timeout=TIMEOUT):
        self.url = normalize_url(url)
        if not token:
            raise GraylogError("No Graylog token is set.")
        if tls not in TLS_MODES:
            raise GraylogError("Unknown TLS mode.")
        if tls == "ca" and not (ca_pem or "").strip():
            raise GraylogError("TLS mode is 'custom CA' but no CA certificate is set.")
        self._token = token
        self.tls = tls
        self._ca_pem = ca_pem or ""
        self._session = session or requests.Session()
        self._timeout = timeout

    @contextmanager
    def _verify(self):
        if self.tls == "insecure":
            yield False
        elif self.tls == "ca":
            handle, path = tempfile.mkstemp(suffix=".pem", prefix="fwgui-graylog-ca-")
            try:
                with os.fdopen(handle, "w") as out:
                    out.write(self._ca_pem)
                yield path
            finally:
                os.unlink(path)
        else:
            yield True

    def _request(self, method, path, **kwargs):
        headers = {"X-Requested-By": "fw-gui", **kwargs.pop("headers", {})}
        with self._verify() as verify:
            try:
                response = self._session.request(
                    method,
                    self.url + path,
                    auth=(self._token, "token"),
                    headers=headers,
                    verify=verify,
                    timeout=self._timeout,
                    allow_redirects=False,  # never resend the token elsewhere
                    **kwargs,
                )
            except requests.exceptions.SSLError:
                raise GraylogError(
                    "TLS certificate check failed. Use a custom CA, or turn off "
                    "verification for a self-signed certificate."
                ) from None
            except requests.exceptions.Timeout:
                raise GraylogError("Graylog did not answer in time.") from None
            except requests.exceptions.ConnectionError:
                raise GraylogError("Could not connect to Graylog.") from None
            except requests.exceptions.RequestException:
                raise GraylogError("Graylog request failed.") from None
        status = response.status_code
        if status in (401, 403):
            response.close()
            raise GraylogError(
                "Graylog rejected the token (HTTP %d). Check the token and that its "
                "user may search the firewall's messages." % status
            )
        if 300 <= status < 400:
            response.close()
            raise GraylogError(
                "Graylog redirected the request (HTTP %d). Enter the final URL "
                "(e.g. https:// instead of http://)." % status
            )
        if status >= 400:
            response.close()
            raise GraylogError(f"Graylog returned HTTP {status}.")
        return response

    def _json(self, response):
        try:
            return response.json()
        except ValueError:
            raise GraylogError("Graylog sent a response that is not JSON. Is this the Graylog URL?") from None

    def server_version(self):
        """Graylog server version string (connection test)."""
        data = self._json(self._request("GET", "/api/system", headers={"Accept": "application/json"}))
        version = data.get("version") if isinstance(data, dict) else None
        if not version:
            raise GraylogError("Graylog sent no version. Is this the Graylog URL?")
        return str(version).split("+")[0]

    def counts(self, base_query, queries, range_seconds):
        """
        Hit count per query in one time window.

        Args:
            base_query: Lucene query every count is narrowed by (the source).
            queries: ``{key: lucene_query}``.
            range_seconds: relative time window.

        Returns:
            dict: ``{key: int}``.
        """
        keys = list(queries)
        result = {}
        for start in range(0, len(keys), COUNT_BATCH):
            batch = keys[start:start + COUNT_BATCH]
            types = [
                {
                    "id": f"c{i}",
                    "type": "pivot",
                    "query": {"type": "elasticsearch", "query_string": queries[key]},
                    "row_groups": [],
                    "series": [{"type": "count", "id": "count()"}],
                    "rollup": True,
                }
                for i, key in enumerate(batch)
            ]
            search_types = self._sync(base_query, range_seconds, types)
            for i, key in enumerate(batch):
                result[key] = _pivot_count(search_types.get(f"c{i}"))
        return result

    def sources(self, range_seconds=86400, limit=20):
        """
        Syslog sources that sent VyOS firewall log lines in the window,
        busiest first: ``[(source, count), ...]``. ``source`` is a core
        Graylog field, so this needs no extractor.
        """
        search_types = self._sync(FIREWALL_LINE_QUERY, range_seconds, [{
            "id": "s",
            "type": "pivot",
            "row_groups": [{"type": "values", "fields": ["source"], "limit": int(limit)}],
            "series": [{"type": "count", "id": "count()"}],
            "rollup": True,
        }])
        result = []
        for row in (search_types.get("s") or {}).get("rows") or []:
            key = row.get("key") or []
            if len(key) != 1:
                continue  # the rollup (grand total) row
            result.append((str(key[0]), _pivot_count({"rows": [row]})))
        result.sort(key=lambda item: -item[1])
        return result

    def _sync(self, base_query, range_seconds, search_types):
        body = {
            "queries": [{
                "id": "q",
                "query": {"type": "elasticsearch", "query_string": base_query},
                "timerange": {"type": "relative", "range": int(range_seconds)},
                "search_types": search_types,
            }]
        }
        data = self._json(self._request(
            "POST", "/api/views/search/sync",
            headers={"Accept": "application/json"}, json=body,
        ))
        try:
            query = data["results"]["q"]
        except (KeyError, TypeError):
            raise GraylogError("Graylog sent an unexpected search response.") from None
        if query.get("errors"):
            first = query["errors"][0]
            detail = first.get("description") if isinstance(first, dict) else None
            raise GraylogError("Graylog search failed" + (f": {detail}" if detail else "."))
        return query.get("search_types") or {}

    def messages(self, query, range_seconds, cap):
        """
        Newest-first raw messages, at most ``cap``.

        Returns:
            tuple: (rows, total). ``rows`` is a list of ``{"timestamp",
            "source", "message"}`` (timestamp ISO 8601 UTC); ``total`` is how
            many messages matched in the window.
        """
        search_types = self._sync(query, range_seconds, [{
            "id": "m",
            "type": "messages",
            "limit": int(cap),
            "offset": 0,
            "sort": [{"field": "timestamp", "order": "DESC"}],
            "fields": ["timestamp", "source", "message"],
        }])
        result = search_types.get("m") or {}
        rows = []
        for item in result.get("messages") or []:
            message = item.get("message") if isinstance(item, dict) else None
            if not isinstance(message, dict):
                continue
            rows.append({
                "timestamp": str(message.get("timestamp") or ""),
                "source": str(message.get("source") or ""),
                "message": str(message.get("message") or ""),
            })
        try:
            total = int(result.get("total_results") or len(rows))
        except (TypeError, ValueError):
            total = len(rows)
        return rows[:cap], total


def _pivot_count(search_type):
    """Count from a no-row-group count pivot (rollup row, else ``total``)."""
    if not isinstance(search_type, dict):
        return 0
    for row in search_type.get("rows") or []:
        for value in row.get("values") or []:
            if value.get("key") == ["count()"]:
                try:
                    return int(value.get("value") or 0)
                except (TypeError, ValueError):
                    return 0
    try:
        return int(search_type.get("total") or 0)
    except (TypeError, ValueError):
        return 0
