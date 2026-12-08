import pytest

import app as hubrise
from conftest import auth_headers, register_and_login


def test_registration_policy_and_csrf(client):
    assert client.post('/api/register', json={'username': 'ab', 'password': 'password123'}).status_code == 400
    assert client.post('/api/register', json={'username': 'alice', 'password': 'short'}).status_code == 400
    token, me = register_and_login(client)
    assert me['is_admin'] is True

    response = client.post('/api/apprise-endpoints', json={'endpoint': 'discord://123/token', 'name': 'Discord'})
    assert response.status_code == 403
    response = client.post(
        '/api/apprise-endpoints',
        json={'endpoint': 'discord://123/token', 'name': 'Discord'},
        headers=auth_headers(token),
    )
    assert response.status_code == 201, response.get_json()


def test_password_change_revokes_other_sessions(client):
    token, _ = register_and_login(client)
    other = hubrise.app.test_client()
    other.post('/api/login', json={'username': 'alice', 'password': 'password123'})
    assert other.get('/api/user').status_code == 200

    response = client.put(
        '/api/me/password',
        json={'current_password': 'password123', 'new_password': 'newpassword123'},
        headers=auth_headers(token),
    )
    assert response.status_code == 200, response.get_json()
    assert other.get('/api/user').status_code == 401
    assert client.get('/api/user').status_code == 200


def test_api_404_is_json(client):
    response = client.get('/api/does-not-exist')
    assert response.status_code == 404
    assert response.get_json() == {'error': 'Not found'}


def test_secrets_are_encrypted_and_masked(client):
    token, me = register_and_login(client)
    response = client.post(
        '/api/apprise-endpoints',
        json={'endpoint': 'discord://123/secret-token', 'name': 'Team Discord'},
        headers=auth_headers(token),
    )
    assert response.status_code == 201

    data = client.get('/api/apprise-endpoints').get_json()
    assert data[0]['name'] == 'Team Discord'
    assert 'secret-token' not in data[0]['endpoint']
    assert 'secret-token' not in data[0]['endpoint_masked']

    with hubrise.app.app_context():
        stored = hubrise.AppriseEndpoint.query.one()
        assert stored.endpoint.startswith('enc:v1:')
        assert 'secret-token' not in stored.endpoint
        assert hubrise.secret_store.decrypt(stored.endpoint) == 'discord://123/secret-token'


def test_plaintext_secrets_are_migrated(client):
    register_and_login(client)
    with hubrise.app.app_context():
        user = hubrise.User.query.one()
        endpoint = hubrise.AppriseEndpoint(user_id=user.id, endpoint='discord://1/plain', name='Legacy')
        hubrise.db.session.add(endpoint)
        hubrise.db.session.commit()
    hubrise.init_database()
    with hubrise.app.app_context():
        endpoint = hubrise.AppriseEndpoint.query.one()
        assert endpoint.endpoint.startswith('enc:v1:')


def test_admin_token_is_encrypted_and_masked(admin, monkeypatch):
    client, token, _ = admin
    monkeypatch.setattr(hubrise.GitHubAPI, 'test_token', lambda self, value: True)
    response = client.post(
        '/api/admin/tokens',
        json={'platform': 'github', 'token': 'ghp_1234567890abcdef', 'label': 'CI'},
        headers=auth_headers(token),
    )
    assert response.status_code == 201, response.get_json()
    with hubrise.app.app_context():
        stored = hubrise.PlatformToken.query.one()
        assert stored.token.startswith('enc:v1:')
        assert hubrise.secret_store.decrypt(stored.token) == 'ghp_1234567890abcdef'
    config = client.get('/api/admin/config').get_json()
    assert config['tokens'][0]['token'] == 'ghp_…cdef'


def test_routing_modes_and_ownership(admin):
    client, token, me = admin
    first = client.post(
        '/api/apprise-endpoints', json={'endpoint': 'discord://1/one', 'name': 'One'},
        headers=auth_headers(token),
    ).get_json()['id']
    second = client.post(
        '/api/apprise-endpoints', json={'endpoint': 'discord://2/two', 'name': 'Two'},
        headers=auth_headers(token),
    ).get_json()['id']
    with hubrise.app.app_context():
        user = hubrise.User.query.one()
        repo = hubrise.Repository(
            user_id=user.id, repo_url='https://github.com/a/b', repo_owner='a', repo_name='b',
            platform='github', notify_mode='all',
        )
        hubrise.db.session.add(repo)
        hubrise.db.session.commit()
        repo_id = repo.id

    response = client.get(f'/api/repositories/{repo_id}/routing')
    assert response.status_code == 200
    assert response.get_json()['mode'] == 'all'
    assert len(response.get_json()['available_endpoints']) == 2

    response = client.put(
        f'/api/repositories/{repo_id}/routing',
        json={'mode': 'selected', 'endpoint_ids': [first]},
        headers=auth_headers(token),
    )
    assert response.status_code == 200
    assert client.get(f'/api/repositories/{repo_id}/routing').get_json()['endpoint_ids'] == [first]

    with hubrise.app.app_context():
        repo = hubrise.db.session.get(hubrise.Repository, repo_id)
        assert [ep.id for ep in hubrise._endpoints_for_repository(repo)] == [first]
        repo.notify_mode = 'none'
        hubrise.db.session.commit()
        assert hubrise._endpoints_for_repository(repo) == []


def test_routing_rejects_another_users_endpoint(admin):
    client, token, _ = admin
    other = hubrise.app.test_client()
    other_token, _ = register_and_login(other, 'bob', 'password123')
    foreign = other.post(
        '/api/apprise-endpoints', json={'endpoint': 'discord://9/foreign', 'name': 'Foreign'},
        headers=auth_headers(other_token),
    ).get_json()['id']
    with hubrise.app.app_context():
        user = hubrise.User.query.filter_by(username='admin').one()
        repo = hubrise.Repository(
            user_id=user.id, repo_url='https://github.com/a/b', repo_owner='a', repo_name='b',
            platform='github',
        )
        hubrise.db.session.add(repo)
        hubrise.db.session.commit()
        repo_id = repo.id
    response = client.put(
        f'/api/repositories/{repo_id}/routing',
        json={'mode': 'selected', 'endpoint_ids': [foreign]},
        headers=auth_headers(token),
    )
    assert response.status_code == 400


def test_outbox_delivery_retry(client, monkeypatch):
    token, _ = register_and_login(client)
    endpoint_id = client.post(
        '/api/apprise-endpoints', json={'endpoint': 'discord://1/one', 'name': 'One'},
        headers=auth_headers(token),
    ).get_json()['id']
    with hubrise.app.app_context():
        user = hubrise.User.query.one()
        repo = hubrise.Repository(
            user_id=user.id, repo_url='https://github.com/a/b', repo_owner='a', repo_name='b',
            platform='github', notify_mode='all', initialized=True,
        )
        hubrise.db.session.add(repo)
        hubrise.db.session.commit()
        info = {
            'tag_name': 'v1', 'name': 'One', 'body': 'notes',
            'html_url': 'https://github.com/a/b/releases/tag/v1', 'prerelease': False,
        }
        assert hubrise.monitor_service._queue_notifications(repo, info) == 1
        assert hubrise.monitor_service._queue_notifications(repo, info) == 0
        hubrise.db.session.commit()

    monkeypatch.setattr(hubrise.monitor_service, '_send_apprise_notification', lambda *args, **kwargs: (True, None))
    stats = hubrise.delivery_worker.process_once()
    assert stats['sent'] == 1
    with hubrise.app.app_context():
        delivery = hubrise.NotificationDelivery.query.one()
        assert delivery.status == 'sent'
        assert delivery.attempts == 1


def test_poll_records_status_and_backoff(client, monkeypatch):
    register_and_login(client)
    with hubrise.app.app_context():
        user = hubrise.User.query.one()
        repo = hubrise.Repository(
            user_id=user.id, repo_url='https://github.com/a/b', repo_owner='a', repo_name='b',
            platform='github', initialized=True, latest_release='v1',
        )
        hubrise.db.session.add(repo)
        hubrise.db.session.commit()

    monkeypatch.setattr(
        hubrise.monitor_service, '_fetch_latest',
        lambda repo, pre: ({'tag_name': 'v2', 'name': 'Two', 'body': 'notes', 'html_url': 'https://x', 'published_at': '2026-01-01T00:00:00Z', 'prerelease': False}, None),
    )
    stats = hubrise.monitor_service.run_once(force=True)
    assert stats['checked'] == 1 and stats['releases'] == 1
    with hubrise.app.app_context():
        repo = hubrise.Repository.query.one()
        assert repo.latest_release == 'v2'
        assert repo.last_check_ok is True
        assert hubrise.PollRun.query.one().status == 'success'

    monkeypatch.setattr(hubrise.monitor_service, '_fetch_latest', lambda repo, pre: (None, 'HTTP 500'))
    stats = hubrise.monitor_service.run_once(force=True)
    assert stats['failed'] == 1
    with hubrise.app.app_context():
        repo = hubrise.Repository.query.one()
        assert repo.last_check_ok is False
        assert repo.last_error == 'HTTP 500'
        assert repo.consecutive_failures == 1
        assert repo.next_check_at > hubrise._utcnow_naive()


def test_platform_helpers_reject_unsafe_inputs():
    assert hubrise._tag_is_prerelease('v1.0.0-rc1') is True
    assert hubrise._tag_is_prerelease('v1.0.0') is False
    with pytest.raises(ValueError):
        hubrise._split_repository_url('https://user:pass@github.com/a/b')
    with pytest.raises(ValueError):
        hubrise._split_repository_url('ftp://github.com/a/b')
    assert hubrise._web_url_is_safe('http://127.0.0.1/hook') is False
    assert hubrise._web_url_is_safe('dbus://session') is False
    assert hubrise._web_url_is_safe('discord://123/token') is True
