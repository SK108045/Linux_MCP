"""Walk through the OAuth steps ChatGPT performs, against the real app (no live mailbox)."""

import base64
import hashlib
import secrets
from urllib.parse import parse_qs, urlparse

import pytest
from starlette.testclient import TestClient

from linux_mcp import server
from linux_mcp.config import Settings

PUBLIC = "https://linux-mcp.example.com"
PASSPHRASE = "correct horse battery staple"
REDIRECT = "https://chatgpt.com/connector/oauth/abc123"


@pytest.fixture
def client(monkeypatch, tmp_path):
    monkeypatch.setenv("MCP_TRANSPORT", "streamable-http")
    monkeypatch.setenv("MCP_PUBLIC_URL", PUBLIC)
    monkeypatch.setenv("OAUTH_OWNER_PASSWORD", PASSPHRASE)
    monkeypatch.setenv("OAUTH_DB_PATH", str(tmp_path / "oauth.sqlite3"))
    monkeypatch.setenv("MCP_ALLOWED_HOSTS", "linux-mcp.example.com")
    monkeypatch.setenv(
        "OAUTH_ALLOWED_REDIRECT_HOSTS",
        "chatgpt.com,oauth-redirect.googleusercontent.com,"
        "oauth-redirect-sandbox.googleusercontent.com,oauth-redirect-test.googleusercontent.com",
    )
    ssh_key = tmp_path / "id_ed25519"
    ssh_key.write_text("unit test SSH key placeholder")
    ssh_key.chmod(0o600)
    known_hosts = tmp_path / "known_hosts"
    known_hosts.write_text("linux-mcp.example.com ssh-ed25519 AAAATEST")
    monkeypatch.setenv("SSH_KEY_PATH", str(ssh_key))
    monkeypatch.setenv("SSH_KNOWN_HOSTS_PATH", str(known_hosts))
    monkeypatch.setenv("COMMAND_AUDIT_LOG", str(tmp_path / "audit.jsonl"))
    settings = Settings.from_env()
    settings.validate_http()
    security = server.TransportSecuritySettings(allowed_hosts=list(settings.allowed_hosts))
    app = server.build_oauth_app(settings, security)
    with TestClient(app, base_url=PUBLIC, follow_redirects=False) as test_client:
        yield test_client


def _register(client, name="ChatGPT", redirect=REDIRECT):
    return client.post(
        "/register",
        json={
            "client_name": name,
            "redirect_uris": [redirect],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "client_secret_post",
        },
    )


def _pkce():
    verifier = secrets.token_urlsafe(48)
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    )
    return verifier, challenge


def _start_login(client, info, challenge, resource=f"{PUBLIC}/mcp", redirect=REDIRECT):
    response = client.get(
        "/authorize",
        params={
            "response_type": "code",
            "client_id": info["client_id"],
            "redirect_uri": redirect,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": "state-xyz",
            "resource": resource,
        },
    )
    assert response.status_code == 302
    location = urlparse(response.headers["location"])
    assert location.path == "/oauth/login"
    return parse_qs(location.query)["request_id"][0]


def _full_login(client, redirect=REDIRECT):
    info = _register(client, redirect=redirect).json()
    verifier, challenge = _pkce()
    request_id = _start_login(client, info, challenge, redirect=redirect)
    approve = client.post(
        "/oauth/login",
        content=f"request_id={request_id}&password={PASSPHRASE.replace(' ', '+')}",
        headers={"content-type": "application/x-www-form-urlencoded"},
    )
    assert approve.status_code == 302
    query = parse_qs(urlparse(approve.headers["location"]).query)
    assert query["state"] == ["state-xyz"]
    return info, verifier, query["code"][0]


def _exchange(client, info, verifier, code, redirect=REDIRECT):
    return client.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect,
            "client_id": info["client_id"],
            "client_secret": info["client_secret"],
            "code_verifier": verifier,
        },
    )


def test_mcp_endpoint_asks_for_oauth_when_no_token(client):
    response = client.post("/mcp", json={})
    assert response.status_code == 401
    assert "resource_metadata" in response.headers["www-authenticate"]


def test_discovery_documents_are_published(client):
    resource = client.get("/.well-known/oauth-protected-resource/mcp").json()
    assert resource["resource"] == f"{PUBLIC}/mcp"
    assert resource["authorization_servers"][0].rstrip("/") == PUBLIC

    metadata = client.get("/.well-known/oauth-authorization-server").json()
    assert metadata["registration_endpoint"].endswith("/register")
    assert "S256" in metadata["code_challenge_methods_supported"]


def test_health_needs_no_login(client):
    assert client.get("/health").json()["status"] == "ok"


def test_register_get_explains_post_method(client):
    response = client.get("/register")
    assert response.status_code == 200
    info = response.json()
    assert info["method"] == "POST"
    assert info["content_type"] == "application/json"


def test_google_connected_apps_redirect_hosts_can_register(client):
    for host, path in (
        ("oauth-redirect.googleusercontent.com", "/r/linux-mcp-check"),
        ("oauth-redirect-sandbox.googleusercontent.com", "/r/linux-mcp-check"),
        ("oauth-redirect-test.googleusercontent.com", "/a/linux-mcp-check"),
    ):
        response = _register(client, name="Gemini Connected Apps", redirect=f"https://{host}{path}")
        assert response.status_code == 201, response.text


def test_full_login_gives_a_working_token_and_code_is_single_use(client):
    info, verifier, code = _full_login(client)
    first = _exchange(client, info, verifier, code)
    assert first.status_code == 200
    tokens = first.json()
    assert tokens["token_type"].lower() == "bearer"
    assert tokens["refresh_token"]

    replay = _exchange(client, info, verifier, code)
    assert replay.status_code == 400

    # The token is accepted by the MCP endpoint (anything but 401 means the login worked).
    call = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "test", "version": "1"},
            },
        },
        headers={
            "authorization": f"Bearer {tokens['access_token']}",
            "accept": "application/json, text/event-stream",
        },
    )
    assert call.status_code != 401


def test_wrong_pkce_verifier_is_rejected(client):
    info, _, code = _full_login(client)
    response = _exchange(client, info, "not-the-right-verifier-not-the-right-verifier", code)
    assert response.status_code == 400


def test_wrong_passphrase_is_refused_and_good_one_is_blocked_after_lockout(client):
    info = _register(client).json()
    _, challenge = _pkce()
    request_id = _start_login(client, info, challenge)
    headers = {"content-type": "application/x-www-form-urlencoded"}

    for _ in range(5):
        bad = client.post(
            "/oauth/login", content=f"request_id={request_id}&password=nope", headers=headers
        )
        assert bad.status_code == 401

    locked = client.post(
        "/oauth/login",
        content=f"request_id={request_id}&password={PASSPHRASE.replace(' ', '+')}",
        headers=headers,
    )
    assert locked.status_code == 429


def test_client_name_is_escaped_on_the_login_page(client):
    info = _register(client, name="<script>alert(1)</script>").json()
    _, challenge = _pkce()
    request_id = _start_login(client, info, challenge)
    page = client.get("/oauth/login", params={"request_id": request_id})
    assert "<script>alert(1)</script>" not in page.text
    assert "&lt;script&gt;" in page.text
    assert page.headers["cache-control"] == "no-store"
    assert page.headers["x-frame-options"] == "DENY"


def test_unknown_redirect_host_cannot_register(client):
    response = _register(client, redirect="https://evil.example.org/callback")
    assert response.status_code == 400
    assert response.json()["error"] == "invalid_redirect_uri"


def test_wrong_resource_is_rejected(client):
    info = _register(client).json()
    _, challenge = _pkce()
    response = client.get(
        "/authorize",
        params={
            "response_type": "code",
            "client_id": info["client_id"],
            "redirect_uri": REDIRECT,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "resource": "https://other.example.com/mcp",
        },
    )
    assert response.status_code == 302
    assert "error=invalid_target" in response.headers["location"]
    assert "code=" not in response.headers["location"]


def test_expired_login_link_is_refused(client):
    page = client.get("/oauth/login", params={"request_id": "does-not-exist"})
    assert page.status_code == 400


def test_refresh_rotates_tokens_and_revoke_works(client):
    info, verifier, code = _full_login(client)
    tokens = _exchange(client, info, verifier, code).json()

    refreshed = client.post(
        "/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": tokens["refresh_token"],
            "client_id": info["client_id"],
            "client_secret": info["client_secret"],
        },
    )
    assert refreshed.status_code == 200
    new_tokens = refreshed.json()
    assert new_tokens["access_token"] != tokens["access_token"]
    assert new_tokens["refresh_token"] != tokens["refresh_token"]

    old = client.post(
        "/mcp", json={}, headers={"authorization": f"Bearer {tokens['access_token']}"}
    )
    assert old.status_code == 401

    revoke = client.post(
        "/revoke",
        data={
            "token": new_tokens["access_token"],
            "client_id": info["client_id"],
            "client_secret": info["client_secret"],
        },
    )
    assert revoke.status_code == 200
    after = client.post(
        "/mcp", json={}, headers={"authorization": f"Bearer {new_tokens['access_token']}"}
    )
    assert after.status_code == 401


def test_google_refresh_token_is_persistent(client):
    google_redirect = "https://oauth-redirect.googleusercontent.com/r/linux-mcp-test"
    info, verifier, code = _full_login(client, redirect=google_redirect)
    tokens = _exchange(client, info, verifier, code, redirect=google_redirect).json()

    for _ in range(2):
        refreshed = client.post(
            "/token",
            data={
                "grant_type": "refresh_token",
                "refresh_token": tokens["refresh_token"],
                "client_id": info["client_id"],
                "client_secret": info["client_secret"],
            },
        )
        assert refreshed.status_code == 200
        latest = refreshed.json()
        assert latest["refresh_token"] == tokens["refresh_token"]
        assert latest["access_token"] != tokens["access_token"]
        tokens = latest


def test_tokens_are_stored_hashed(client, tmp_path):
    info, verifier, code = _full_login(client)
    tokens = _exchange(client, info, verifier, code).json()
    raw = (tmp_path / "oauth.sqlite3").read_bytes()
    assert tokens["access_token"].encode() not in raw
    assert tokens["refresh_token"].encode() not in raw
    assert code.encode() not in raw
