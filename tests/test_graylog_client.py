"""Tests for package.graylog_client: requests calls are faked, no network."""

import os

import pytest
import requests

from package.graylog_client import (
    COUNT_BATCH,
    GraylogClient,
    GraylogError,
    normalize_url,
    quote_phrase,
)

TOKEN = "s3cr3t-token-value"


class FakeResponse:
    def __init__(self, status=200, data=None, text=None):
        self.status_code = status
        self._data = data
        self._text = text
        self.closed = False

    def json(self):
        if self._data is None:
            raise ValueError("no json")
        return self._data

    def close(self):
        self.closed = True


class FakeSession:
    """Records each request; answers from a list or a callable."""

    def __init__(self, *responses, raises=None, handler=None):
        self.responses = list(responses)
        self.raises = raises
        self.handler = handler
        self.calls = []

    def request(self, method, url, **kwargs):
        verify = kwargs.get("verify")
        if isinstance(verify, str):
            kwargs["ca_seen"] = open(verify).read()
            kwargs["ca_exists_during_call"] = os.path.exists(verify)
        self.calls.append((method, url, kwargs))
        if self.raises:
            raise self.raises
        if self.handler:
            return self.handler(method, url, kwargs)
        return self.responses.pop(0)


def client(session, **kwargs):
    return GraylogClient("https://graylog.example.com/", TOKEN, session=session, **kwargs)


def sync_result(search_types, errors=None):
    return {"results": {"q": {"errors": errors or [], "search_types": search_types}}}


def count_type(n):
    return {"rows": [{"key": [], "values": [{"key": ["count()"], "value": n}]}], "total": n}


class TestUrlAndQuoting:
    @pytest.mark.parametrize("url", [
        "https://graylog.example.com",
        "http://10.0.0.5:9000/",
        "https://example.com/graylog/",
    ])
    def test_valid(self, url):
        assert normalize_url(url) == url.rstrip("/")

    @pytest.mark.parametrize("url", [
        "", "graylog.example.com", "ftp://x.example.com", "file:///etc/passwd",
        "https://user:pw@x.example.com", "https://x.example.com/?a=1",
        "https://x.example.com/#f", "https://x.example.com:99999",
    ])
    def test_invalid(self, url):
        with pytest.raises(GraylogError):
            normalize_url(url)

    def test_quote_phrase(self):
        assert quote_phrase("ipv4-NAM-wan-10-D") == '"ipv4-NAM-wan-10-D"'
        assert quote_phrase('a"b\\c') == '"a\\"b\\\\c"'


class TestRequest:
    def test_auth_headers_and_no_redirects(self):
        session = FakeSession(FakeResponse(data={"version": "7.2.2+94adc86"}))
        assert client(session).server_version() == "7.2.2"
        method, url, kwargs = session.calls[0]
        assert (method, url) == ("GET", "https://graylog.example.com/api/system")
        assert kwargs["auth"] == (TOKEN, "token")
        assert kwargs["headers"]["X-Requested-By"] == "fw-gui"
        assert kwargs["allow_redirects"] is False
        assert kwargs["verify"] is True
        assert kwargs["timeout"]

    def test_insecure(self):
        session = FakeSession(FakeResponse(data={"version": "6.1.0"}))
        client(session, tls="insecure").server_version()
        assert session.calls[0][2]["verify"] is False

    def test_custom_ca_written_then_removed(self):
        pem = "-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----\n"
        session = FakeSession(FakeResponse(data={"version": "6.1.0"}))
        client(session, tls="ca", ca_pem=pem).server_version()
        kwargs = session.calls[0][2]
        assert kwargs["ca_seen"] == pem and kwargs["ca_exists_during_call"]
        assert not os.path.exists(kwargs["verify"])

    def test_bad_settings(self):
        with pytest.raises(GraylogError):
            GraylogClient("https://x.example.com", "")
        with pytest.raises(GraylogError):
            GraylogClient("https://x.example.com", TOKEN, tls="nope")
        with pytest.raises(GraylogError):
            GraylogClient("https://x.example.com", TOKEN, tls="ca", ca_pem=" ")

    @pytest.mark.parametrize("status,needle", [
        (401, "rejected the token"), (403, "rejected the token"),
        (301, "redirected"), (500, "HTTP 500"), (415, "HTTP 415"),
    ])
    def test_http_errors(self, status, needle):
        response = FakeResponse(status=status)
        with pytest.raises(GraylogError, match=needle) as caught:
            client(FakeSession(response)).server_version()
        assert TOKEN not in str(caught.value)
        assert response.closed

    @pytest.mark.parametrize("exc,needle", [
        (requests.exceptions.SSLError("x"), "TLS certificate"),
        (requests.exceptions.ConnectTimeout("x"), "in time"),
        (requests.exceptions.ConnectionError("x"), "connect"),
    ])
    def test_transport_errors(self, exc, needle):
        with pytest.raises(GraylogError, match=needle):
            client(FakeSession(raises=exc)).server_version()

    def test_not_json(self):
        with pytest.raises(GraylogError, match="not JSON"):
            client(FakeSession(FakeResponse(data=None))).server_version()


class TestCounts:
    def test_batched_counts(self):
        queries = {f"p{i}": f'message:"p{i}"' for i in range(COUNT_BATCH + 3)}

        def handler(method, url, kwargs):
            types = kwargs["json"]["queries"][0]["search_types"]
            return FakeResponse(data=sync_result({
                t["id"]: count_type(int(t["query"]["query_string"].split('"p')[1][:-1]))
                for t in types
            }))

        session = FakeSession(handler=handler)
        result = client(session).counts('source:"fw"', queries, 3600)
        assert len(session.calls) == 2
        assert result == {f"p{i}": i for i in range(COUNT_BATCH + 3)}
        body = session.calls[0][2]["json"]["queries"][0]
        assert body["query"]["query_string"] == 'source:"fw"'
        assert body["timerange"] == {"type": "relative", "range": 3600}
        assert session.calls[0][1].endswith("/api/views/search/sync")

    def test_missing_type_counts_zero(self):
        session = FakeSession(FakeResponse(data=sync_result({})))
        assert client(session).counts("x", {"a": "y"}, 60) == {"a": 0}

    def test_search_error(self):
        session = FakeSession(FakeResponse(data=sync_result(
            {}, errors=[{"description": "Cannot parse query"}])))
        with pytest.raises(GraylogError, match="Cannot parse query"):
            client(session).counts("x", {"a": "y"}, 60)

    def test_unexpected_shape(self):
        with pytest.raises(GraylogError, match="unexpected"):
            client(FakeSession(FakeResponse(data={"nope": 1}))).counts("x", {"a": "y"}, 60)


class TestMessages:
    def test_sorted_capped(self):
        messages = [
            {"message": {"timestamp": f"2026-11-30T05:00:{i:02d}.000Z", "source": "fw",
                         "message": f"line {i}", "_id": str(i)}}
            for i in range(5)
        ]
        session = FakeSession(FakeResponse(data=sync_result(
            {"m": {"messages": messages + ["junk"], "total_results": 9548}})))
        rows, total = client(session).messages('source:"fw"', 3600, 3)
        assert total == 9548
        assert rows == [
            {"timestamp": f"2026-11-30T05:00:{i:02d}.000Z", "source": "fw", "message": f"line {i}"}
            for i in range(3)
        ]
        search_type = session.calls[0][2]["json"]["queries"][0]["search_types"][0]
        assert search_type["type"] == "messages"
        assert search_type["limit"] == 3
        assert search_type["sort"] == [{"field": "timestamp", "order": "DESC"}]
        assert search_type["fields"] == ["timestamp", "source", "message"]

    def test_empty(self):
        session = FakeSession(FakeResponse(data=sync_result({"m": {"messages": []}})))
        assert client(session).messages("x", 60, 10) == ([], 0)


class TestSources:
    def test_sources_busiest_first_without_rollup(self):
        rows = [
            {"key": ["fw-b"], "values": [{"key": ["count()"], "value": 5}]},
            {"key": ["fw-a"], "values": [{"key": ["count()"], "value": 50}]},
            {"key": [], "values": [{"key": ["count()"], "value": 55}]},
        ]
        session = FakeSession(FakeResponse(data=sync_result({"s": {"rows": rows}})))
        assert client(session).sources() == [("fw-a", 50), ("fw-b", 5)]
        body = session.calls[0][2]["json"]["queries"][0]
        assert body["search_types"][0]["row_groups"][0]["fields"] == ["source"]
        assert "message:kernel" in body["query"]["query_string"]
        assert body["timerange"]["range"] == 86400
