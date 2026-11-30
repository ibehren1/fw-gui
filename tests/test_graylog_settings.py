"""Tests for package.graylog_settings: system.graylog on a config document."""

import pytest

from package.graylog_client import GraylogClient, GraylogError
from package.graylog_settings import (
    clear_settings,
    client_for,
    effective_source,
    get_settings,
    set_settings,
    token_fernet,
)

SECRET = "app-secret-for-tests"
TOKEN = "graylog-token-123"


@pytest.fixture
def user_data():
    return {"system": {"hostname": "10.0.0.1", "port": "22"}}


def form(**overrides):
    values = {"url": "https://graylog.example.com/", "token": TOKEN,
              "source": "", "tls": "verify", "ca_pem": ""}
    values.update(overrides)
    return values


def test_save_encrypts_token_and_hides_it(user_data):
    assert set_settings(user_data, form(), SECRET) is None
    stored = user_data["system"]["graylog"]
    assert stored["url"] == "https://graylog.example.com"
    assert TOKEN not in str(stored)
    assert token_fernet(SECRET).decrypt(stored["token_enc"].encode()).decode() == TOKEN
    shown = get_settings(user_data)
    assert shown["token_set"] and shown["configured"]
    assert TOKEN not in str(shown) and stored["token_enc"] not in str(shown)
    assert user_data["system"]["hostname"] == "10.0.0.1"  # untouched


def test_token_key_is_not_the_session_key(user_data):
    set_settings(user_data, form(), SECRET)
    import base64
    import hashlib

    from cryptography.fernet import Fernet, InvalidToken

    session_key = Fernet(base64.urlsafe_b64encode(hashlib.sha256(SECRET.encode()).digest()))
    with pytest.raises(InvalidToken):
        session_key.decrypt(user_data["system"]["graylog"]["token_enc"].encode())


def test_blank_token_keeps_stored(user_data):
    set_settings(user_data, form(), SECRET)
    before = user_data["system"]["graylog"]["token_enc"]
    assert set_settings(user_data, form(token="", source="vyos-1"), SECRET) is None
    assert user_data["system"]["graylog"]["token_enc"] == before
    assert user_data["system"]["graylog"]["source"] == "vyos-1"


def test_first_save_needs_token(user_data):
    assert "token" in set_settings(user_data, form(token=""), SECRET)
    assert "graylog" not in user_data["system"]


@pytest.mark.parametrize("overrides,needle", [
    ({"url": "graylog.example.com"}, "http"),
    ({"url": "https://u:p@g.example.com"}, "credentials"),
    ({"tls": "bogus"}, "TLS"),
    ({"tls": "ca", "ca_pem": ""}, "CA certificate"),
    ({"tls": "ca", "ca_pem": "not a pem"}, "PEM"),
    ({"source": 'a"b'}, "quotes"),
    ({"token": "x" * 600}, "too long"),
])
def test_validation(user_data, overrides, needle):
    error = set_settings(user_data, form(**overrides), SECRET)
    assert error and needle in error
    assert "graylog" not in user_data["system"]


def test_ca_pem_dropped_unless_ca_mode(user_data):
    pem = "-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----"
    set_settings(user_data, form(tls="ca", ca_pem=pem), SECRET)
    assert user_data["system"]["graylog"]["ca_pem"] == pem
    set_settings(user_data, form(tls="insecure", ca_pem=pem, token=""), SECRET)
    assert user_data["system"]["graylog"]["ca_pem"] == ""


def test_effective_source(user_data):
    set_settings(user_data, form(), SECRET)
    assert effective_source(user_data) == "10.0.0.1"
    set_settings(user_data, form(source="vyos-1", token=""), SECRET)
    assert effective_source(user_data) == "vyos-1"
    assert effective_source({"system": {"hostname": "None"}}) == ""


def test_client_for(user_data):
    with pytest.raises(GraylogError, match="not set up"):
        client_for(user_data, SECRET)
    set_settings(user_data, form(tls="insecure"), SECRET)
    client = client_for(user_data, SECRET)
    assert isinstance(client, GraylogClient)
    assert client.url == "https://graylog.example.com" and client.tls == "insecure"
    assert client._token == TOKEN


def test_client_for_after_secret_change(user_data):
    set_settings(user_data, form(), SECRET)
    with pytest.raises(GraylogError, match="enter the token again|Enter the token again"):
        client_for(user_data, "a-different-secret")


def test_clear(user_data):
    set_settings(user_data, form(), SECRET)
    clear_settings(user_data)
    assert "graylog" not in user_data["system"]
    assert not get_settings(user_data)["configured"]
    clear_settings({})  # no system: no error
