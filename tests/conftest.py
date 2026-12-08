import base64
import os
import tempfile

import pytest

# Configure the app before importing it: the module reads these at import time.
os.environ['DATABASE_PATH'] = os.path.join(tempfile.mkdtemp(prefix='hubrise-tests-'), 'test.db')
os.environ['HUBRISE_ENCRYPTION_KEY'] = base64.urlsafe_b64encode(b'0' * 32).decode('ascii')
os.environ['SECRET_KEY'] = 'test-session-secret'
os.environ['ALLOW_PRIVATE_ENDPOINTS'] = 'false'

import app as hubrise  # noqa: E402


@pytest.fixture(autouse=True)
def clean_database():
    hubrise._RATE_EVENTS.clear()
    hubrise._login_failures.clear()
    with hubrise.app.app_context():
        hubrise.db.drop_all()
    hubrise.init_database()
    yield


@pytest.fixture
def client():
    return hubrise.app.test_client()


def register_and_login(client, username='alice', password='password123'):
    response = client.post('/api/register', json={'username': username, 'password': password})
    assert response.status_code == 201, response.get_json()
    response = client.post('/api/login', json={'username': username, 'password': password})
    assert response.status_code == 200, response.get_json()
    me = client.get('/api/user').get_json()
    return me['csrf_token'], me


def auth_headers(token):
    return {'X-CSRF-Token': token}


@pytest.fixture
def admin(client):
    token, me = register_and_login(client, 'admin', 'password123')
    return client, token, me
