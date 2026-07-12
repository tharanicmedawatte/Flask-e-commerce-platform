# =============================================================================
# tests/test_auth.py — Authentication endpoint tests
# =============================================================================


def test_auth_me_without_token_returns_401(client):
    """GET /auth/me without token should return 401."""
    res = client.get("/auth/me")
    assert res.status_code == 401


def test_auth_sync_without_token_returns_401(client):
    """POST /auth/sync without token should return 401."""
    res = client.post("/auth/sync")
    assert res.status_code == 401


def test_auth_sync_with_invalid_token_returns_401(client):
    """POST /auth/sync with fake token should return 401."""
    res = client.post(
        "/auth/sync",
        headers={"Authorization": "Bearer fake.token.here"}
    )
    assert res.status_code == 401


def test_auth_status_returns_200(client):
    """GET /auth/status should return 200 with authenticated=False."""
    res = client.get("/auth/status")
    assert res.status_code == 200
    json = res.get_json()
    assert json["authenticated"] is False
