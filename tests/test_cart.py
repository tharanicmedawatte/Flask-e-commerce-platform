# =============================================================================
# tests/test_cart.py — Cart endpoint security tests
# =============================================================================


def test_get_cart_without_token_returns_401(client):
    """GET /api/v1/cart without token should return 401."""
    res = client.get("/api/v1/cart")
    assert res.status_code == 401


def test_add_to_cart_without_token_returns_401(client):
    """POST /api/v1/cart without token should return 401."""
    res = client.post(
        "/api/v1/cart",
        json={"product_id": "some-id", "quantity": 1}
    )
    assert res.status_code == 401


def test_update_cart_without_token_returns_401(client):
    """PUT /api/v1/cart/<id> without token should return 401."""
    res = client.put(
        "/api/v1/cart/some-cart-item-id",
        json={"quantity": 2}
    )
    assert res.status_code == 401


def test_delete_cart_without_token_returns_401(client):
    """DELETE /api/v1/cart/<id> without token should return 401."""
    res = client.delete("/api/v1/cart/some-cart-item-id")
    assert res.status_code == 401


def test_add_to_cart_with_invalid_token_returns_401(client):
    """POST /api/v1/cart with fake token should return 401."""
    res = client.post(
        "/api/v1/cart",
        json={"product_id": "some-id", "quantity": 1},
        headers={"Authorization": "Bearer fake.token.here"}
    )
    assert res.status_code == 401
