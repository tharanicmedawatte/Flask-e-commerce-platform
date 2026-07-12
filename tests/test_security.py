# =============================================================================
# tests/test_security.py — Security header and CORS tests
# =============================================================================


def test_security_headers_present(client):
    """Response should include key security headers."""
    res = client.get("/api/v1/products")
    assert res.status_code == 200
    # X-Content-Type-Options should be set
    assert res.headers.get("X-Content-Type-Options") == "nosniff"


def test_orders_endpoint_requires_auth(client):
    """GET /orders/history without token should return 401."""
    res = client.get("/orders/history")
    assert res.status_code == 401


def test_checkout_requires_auth(client):
    """POST /orders/create-payment-intent without token should return 401."""
    res = client.post("/orders/create-payment-intent")
    assert res.status_code == 401


def test_admin_order_endpoint_requires_auth(client):
    """GET /orders/<id>/admin without token should return 401."""
    res = client.get("/orders/some-order-id/admin")
    assert res.status_code == 401


def test_sql_injection_in_search(client):
    """SQL injection in search should not cause 500 error."""
    payloads = [
        "' OR '1'='1",
        "'; DROP TABLE products;--",
        "\" OR \"1\"=\"1",
        "1; SELECT * FROM users",
    ]
    for payload in payloads:
        res = client.get(f"/api/v1/products/search?q={payload}")
        assert res.status_code != 500, f"SQL injection caused 500: {payload}"


def test_xss_in_search(client):
    """XSS in search should not cause 500 error."""
    res = client.get("/api/v1/products/search?q=<script>alert(1)</script>")
    assert res.status_code != 500
