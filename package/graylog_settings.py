"""
Per-config Graylog settings: ``system.graylog`` on the firewall config document.

    system.graylog = {
        "url": "https://graylog.example.com",
        "token_enc": "<Fernet ciphertext>",
        "source": "vyos-1",          # "" = use the config's SSH hostname
        "tls": "verify" | "insecure" | "ca",
        "ca_pem": "<PEM>",           # only for tls == "ca"
    }

The token is encrypted with a Fernet key derived from APP_SECRET_KEY (its own
derivation, separate from the session-secret key), so the server can query
Graylog unattended while the database, its backups and config exports hold
only ciphertext. It is never logged, never rendered back to a page, and a
blank token field on save keeps the stored one. Changing APP_SECRET_KEY makes
the stored token unreadable; the user is then asked to enter it again.

Like ``system.host_key`` this is never rendered into the pushed VyOS config.
"""

import base64
import hashlib

from cryptography.fernet import Fernet, InvalidToken

from package.data_file_functions import read_user_data_file, write_user_data_file
from package.graylog_client import TLS_MODES, GraylogClient, GraylogError, normalize_url

_KEY_CONTEXT = b"fw-gui graylog token v1\x00"
MAX_CA_PEM = 64 * 1024
MAX_FIELD = 512


def token_fernet(secret_key):
    """Fernet for the stored Graylog token, derived from APP_SECRET_KEY."""
    digest = hashlib.sha256(_KEY_CONTEXT + (secret_key or "").encode("utf-8")).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def _stored(user_data):
    return ((user_data or {}).get("system") or {}).get("graylog") or {}


def ssh_hostname(user_data):
    """The config's SSH hostname, or "" when none is set."""
    hostname = ((user_data or {}).get("system") or {}).get("hostname") or ""
    return "" if hostname == "None" else hostname


def get_settings(user_data):
    """Settings for display: never the token, only whether one is set."""
    stored = _stored(user_data)
    return {
        "url": stored.get("url", ""),
        "source": stored.get("source", ""),
        "tls": stored.get("tls", "verify"),
        "ca_pem": stored.get("ca_pem", ""),
        "token_set": bool(stored.get("token_enc")),
        "configured": bool(stored.get("url") and stored.get("token_enc")),
        "default_source": ssh_hostname(user_data),
    }


def effective_source(user_data):
    """The Graylog ``source`` to match: the stored one, else the SSH hostname."""
    return _stored(user_data).get("source") or ssh_hostname(user_data)


def set_settings(user_data, form, secret_key):
    """
    Apply the settings form to ``user_data`` in place.

    Form fields: ``url``, ``token`` (blank keeps the stored token),
    ``source``, ``tls``, ``ca_pem``.

    Returns:
        str or None: an error message, or None when saved.
    """
    try:
        url = normalize_url(form.get("url", ""))
    except GraylogError as error:
        return str(error)
    source = (form.get("source") or "").strip()
    tls = form.get("tls") or "verify"
    ca_pem = (form.get("ca_pem") or "").strip()
    token = (form.get("token") or "").strip()
    if len(url) > MAX_FIELD or len(source) > MAX_FIELD or len(token) > MAX_FIELD:
        return "A value is too long."
    if any(c in source for c in "\r\n\"\\"):
        return "Source may not contain quotes, backslashes or line breaks."
    if tls not in TLS_MODES:
        return "Unknown TLS mode."
    if tls == "ca":
        if not ca_pem:
            return "Paste the CA certificate (PEM) for the custom CA mode."
        if len(ca_pem) > MAX_CA_PEM or "-----BEGIN CERTIFICATE-----" not in ca_pem:
            return "The CA certificate must be PEM text (-----BEGIN CERTIFICATE-----)."
    else:
        ca_pem = ""

    stored = dict(_stored(user_data))
    if token:
        stored["token_enc"] = token_fernet(secret_key).encrypt(token.encode("utf-8")).decode("ascii")
    elif not stored.get("token_enc"):
        return "Enter the Graylog access token."
    stored.update(url=url, source=source, tls=tls, ca_pem=ca_pem)
    user_data.setdefault("system", {})["graylog"] = stored
    return None


def clear_settings(user_data):
    """Remove the Graylog settings (and stored token) from ``user_data``."""
    system = (user_data or {}).get("system")
    if isinstance(system, dict):
        system.pop("graylog", None)


def client_for(user_data, secret_key, session=None):
    """
    A ``GraylogClient`` for this config.

    Raises:
        GraylogError: not configured, or the stored token cannot be decrypted
        (APP_SECRET_KEY changed).
    """
    stored = _stored(user_data)
    if not (stored.get("url") and stored.get("token_enc")):
        raise GraylogError("Graylog is not set up for this configuration.")
    try:
        token = token_fernet(secret_key).decrypt(stored["token_enc"].encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError, TypeError):
        raise GraylogError(
            "The stored Graylog token cannot be read (APP_SECRET_KEY changed?). "
            "Enter the token again on the Graylog settings page."
        ) from None
    return GraylogClient(
        stored["url"], token, tls=stored.get("tls", "verify"),
        ca_pem=stored.get("ca_pem", ""), session=session,
    )


def _config_path(session):
    return f"{session['data_dir']}/{session['firewall_name']}"


def read_session_config(session):
    """The selected config document."""
    return read_user_data_file(_config_path(session))


def save_session_settings(session, form, secret_key):
    """Apply the settings form to the selected config; error or None."""
    user_data = read_session_config(session)
    error = set_settings(user_data, form, secret_key)
    if error is None:
        write_user_data_file(_config_path(session), user_data)
    return error


def clear_session_settings(session):
    """Remove Graylog settings from the selected config."""
    user_data = read_session_config(session)
    clear_settings(user_data)
    write_user_data_file(_config_path(session), user_data)


def session_graylog_configured(session):
    """Whether the selected config has Graylog set up (for Logs links)."""
    return get_settings(read_session_config(session))["configured"]
