# =============================================================================
# tests/test_products.py — Product and category endpoint tests
# =============================================================================


def test_get_products_returns_200(client):
    """GET /api/v1/products should return 200 for unauthenticated users."""
    res = client.get("/api/v1/products")
    assert res.status_code == 200


def test_get_products_returns_data_key(client):
    """Response should contain a data key with items list."""
    res = client.get("/api/v1/products")
    json = res.get_json()
    assert "data" in json
    assert "items" in json["data"]


def test_get_products_pagination(client):
    """Pagination keys should be present in response."""
    res = client.get("/api/v1/products?page=1&per_page=12")
    json = res.get_json()
    assert "has_next" in json["data"]
    assert "has_prev" in json["data"]
    assert "total" in json["data"]


def test_get_categories_returns_200(client):
    """GET /api/v1/products/categories should return 200."""
    res = client.get("/api/v1/products/categories")
    assert res.status_code == 200


def test_get_categories_returns_list(client):
    """Categories response should contain a categories list."""
    res = client.get("/api/v1/products/categories")
    json = res.get_json()
    assert "categories" in json
    assert isinstance(json["categories"], list)


def test_search_products_returns_200(client):
    """GET /api/v1/products/search should return 200."""
    res = client.get("/api/v1/products/search?q=sofa")
    assert res.status_code == 200


def test_search_products_sanitises_input(client):
    """Search should not crash on SQL injection attempt."""
    res = client.get("/api/v1/products/search?q=' OR '1'='1")
    assert res.status_code == 200


def test_get_nonexistent_product_returns_404(client):
    """GET /api/v1/products/<invalid-id> should return 404."""
    res = client.get("/api/v1/products/00000000-0000-0000-0000-000000000000")
    assert res.status_code == 404
