# =============================================================================
# tests/conftest.py — shared pytest fixtures
# =============================================================================
import pytest
from app import create_app
from app.extensions import db as _db


@pytest.fixture(scope="session")
def app():
    """Create a Flask test app with SQLite in-memory database."""
    app = create_app("testing")
    with app.app_context():
        _db.create_all()
        yield app
        _db.drop_all()


@pytest.fixture(scope="function")
def client(app):
    """Flask test client."""
    return app.test_client()


@pytest.fixture(scope="function")
def db(app):
    """Database session that rolls back after each test."""
    with app.app_context():
        yield _db
        _db.session.rollback()
