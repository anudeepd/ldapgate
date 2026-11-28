"""Behavioral coverage for middleware authentication, transport, and forwarding."""

import base64
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi import FastAPI
from starlette.requests import Request
from starlette.responses import Response
from starlette.testclient import TestClient

from ldapgate._auth_utils import BasicAuthRateLimiter, _get_request_scheme, _username_log
from ldapgate.config import LDAPConfig, LDAPSettings, ProxySettings
from ldapgate.middleware import LDAPAuthMiddleware, add_ldap_auth
from ldapgate.sessions import SessionManager

SECRET = 'a4f8c2e1b7d9e3f6a1b4c7d0e3f6a9b2c5d8e1f4a7b0c3d6e9f2a5b8c1d4e7'


def _config(**proxy_overrides) -> LDAPConfig:
    proxy = {
        'secret_key': SECRET,
        'secure_cookies': False,
    }
    proxy.update(proxy_overrides)
    return LDAPConfig(
        ldap=LDAPSettings(
            url='ldaps://ldap.example.com:636',
            bind_dn='cn=svc,dc=example,dc=com',
            bind_password='secret',
            base_dn='dc=example,dc=com',
            allowed_users=['alice'],
        ),
        proxy=ProxySettings(**proxy),
    )


def _client(app: FastAPI, **kwargs) -> TestClient:
    kwargs.setdefault('backend_options', {'use_uvloop': True})
    return TestClient(app, **kwargs)


def _app(config: LDAPConfig, *, ldap_auth=None, session_manager=None) -> FastAPI:
    app = FastAPI()

    @app.api_route('/', methods=['GET', 'POST'])
    async def index(request: Request):
        return {
            'user': getattr(request.state, 'user', None),
            'headers': dict(request.headers),
        }

    app.add_middleware(
        LDAPAuthMiddleware,
        config=config,
        ldap_auth=ldap_auth or SimpleNamespace(authenticate=AsyncMock(return_value=False)),
        session_manager=session_manager,
    )
    return app


def _basic(username: str, password: str) -> str:
    return 'Basic ' + base64.b64encode(f'{username}:{password}'.encode()).decode()


def test_username_log_handles_unmasked_and_empty_names():
    assert _username_log('alice', mask=False) == 'alice'
    assert _username_log('ali\r\nce', mask=False) == 'alice'
    assert _username_log('').endswith('***' + _username_log('').split('***')[1])
    assert _username_log('alice') != 'alice'


def test_plain_http_is_allowed_when_secure_cookies_are_off():
    app = _app(_config(secure_cookies=False))
    with _client(app) as client:
        response = client.get('/')
    assert response.status_code == 401
    assert 'Strict-Transport-Security' not in response.headers


def test_secure_cookies_inject_hsts_and_coop_on_https():
    config = _config(secure_cookies=True)
    manager = MagicMock()
    manager.verify_session.return_value = 'alice'
    app = _app(config, session_manager=manager)
    with _client(app) as client:
        response = client.get('/', headers={'X-Forwarded-Proto': 'https'})
    assert response.status_code == 421
    assert response.headers['Strict-Transport-Security'].startswith('max-age=')

    request = Request(
        {
            'type': 'http',
            'method': 'GET',
            'path': '/',
            'headers': [],
            'scheme': 'https',
            'server': ('example.com', 443),
            'client': ('127.0.0.1', 1234),
        }
    )
    middleware = LDAPAuthMiddleware(FastAPI(), config=config, session_manager=manager)
    secured = middleware._add_security_headers(Response(), request)
    assert secured.headers['Cross-Origin-Opener-Policy'] == 'same-origin'


def test_trusted_proxy_can_supply_https_scheme():
    request = Request(
        {
            'type': 'http',
            'method': 'GET',
            'path': '/',
            'headers': [(b'x-forwarded-proto', b'https')],
            'scheme': 'http',
            'server': ('example.com', 80),
            'client': ('127.0.0.1', 1234),
        }
    )
    assert _get_request_scheme(request, ['127.0.0.1']) == 'https'


def test_untrusted_client_cannot_spoof_forwarded_scheme():
    config = _config(secure_cookies=True, trusted_proxies=['10.0.0.0/8'])
    app = _app(config)
    with _client(app) as client:
        response = client.get('/', headers={'X-Forwarded-Proto': 'https'})
    assert response.status_code == 421


def test_basic_auth_lockout_returns_401():
    limiter = BasicAuthRateLimiter(max_failures=1, window_seconds=300, lockout_seconds=60)
    limiter.record_failure('testclient', 'alice')
    config = _config()
    app = _app(config, ldap_auth=SimpleNamespace(authenticate=AsyncMock(return_value=True)))
    app.add_middleware(
        LDAPAuthMiddleware,
        config=config,
        rate_limiter=limiter,
        ldap_auth=SimpleNamespace(authenticate=AsyncMock(return_value=True)),
    )
    with _client(app) as client:
        response = client.get('/', headers={'Authorization': _basic('alice', 'wrong')})
    assert response.status_code == 401


def test_basic_auth_cache_hit_skips_ldap():
    config = _config(basic_auth_cache_ttl=60)
    ldap_auth = SimpleNamespace(authenticate=AsyncMock(return_value=True))
    app = _app(config, ldap_auth=ldap_auth)
    middleware = next(item for item in app.user_middleware if item.cls is LDAPAuthMiddleware)

    with _client(app) as client:
        first = client.get('/', headers={'Authorization': _basic('alice', 'secret')})
        second = client.get('/', headers={'Authorization': _basic('alice', 'secret')})

    assert first.status_code == second.status_code == 200
    assert ldap_auth.authenticate.await_count == 1
    assert middleware.kwargs['config'].proxy.basic_auth_cache_ttl == 60


def test_invalid_basic_credentials_increment_failure():
    config = _config()
    ldap_auth = SimpleNamespace(authenticate=AsyncMock(return_value=False))
    app = _app(config, ldap_auth=ldap_auth)
    with _client(app) as client:
        response = client.get('/', headers={'Authorization': _basic('alice', 'wrong')})
    assert response.status_code == 401
    assert ldap_auth.authenticate.await_count == 1


def test_malformed_basic_credentials_do_not_reach_ldap():
    config = _config()
    ldap_auth = SimpleNamespace(authenticate=AsyncMock(return_value=True))
    app = _app(config, ldap_auth=ldap_auth)
    with _client(app) as client:
        response = client.get('/', headers={'Authorization': 'Basic !!!'})
    assert response.status_code == 401
    ldap_auth.authenticate.assert_not_awaited()


def test_authenticated_request_forwards_authoritative_headers():
    config = _config(user_header='X-Authenticated-User')
    ldap_auth = SimpleNamespace(authenticate=AsyncMock(return_value=True))
    app = _app(config, ldap_auth=ldap_auth)
    with _client(app) as client:
        response = client.get(
            '/',
            headers={
                'Authorization': _basic('alice', 'secret'),
                'X-Forwarded-For': '203.0.113.10',
                'X-Forwarded-Host': 'attacker.example',
                'Host': 'public.example',
            },
        )
    assert response.status_code == 200
    headers = response.json()['headers']
    assert headers['x-authenticated-user'] == 'alice'
    assert headers['x-forwarded-for'] == 'testclient'
    assert headers['x-forwarded-proto'] == 'http'
    assert headers['x-forwarded-host'] == 'public.example'
    assert 'authorization' not in headers


def test_cookie_authenticated_request_forwards_authoritative_headers():
    config = _config()
    manager = MagicMock()
    manager.verify_session.return_value = 'alice'
    app = _app(config, session_manager=manager)
    with _client(app) as client:
        response = client.get('/', headers={'Host': 'public.example'})
    assert response.status_code == 200
    headers = response.json()['headers']
    assert headers['x-forwarded-user'] == 'alice'
    assert headers['x-forwarded-proto'] == 'http'


def test_username_header_injection_is_stripped():
    config = _config()
    ldap_auth = SimpleNamespace(authenticate=AsyncMock(return_value=True))
    app = _app(config, ldap_auth=ldap_auth)
    with _client(app) as client:
        response = client.get('/', headers={'Authorization': _basic('alice\r\nX-Evil: yes', 'secret')})
    assert response.status_code == 200
    assert response.json()['headers']['x-forwarded-user'] == 'aliceX-Evil'


def test_untrusted_host_is_not_forwarded():
    config = _config(trusted_hosts=['allowed.example'])
    manager = MagicMock()
    manager.verify_session.return_value = 'alice'
    app = _app(config, session_manager=manager)
    with _client(app) as client:
        response = client.get('/', headers={'Host': 'blocked.example'})
    assert response.status_code == 200
    assert 'x-forwarded-host' not in response.json()['headers']


def test_browser_redirect_preserves_query():
    app = _app(_config())
    with _client(app, follow_redirects=False) as client:
        response = client.get('/app?tab=one', headers={'Accept': 'text/html'})
    assert response.status_code == 302
    assert response.headers['location'] == '/_auth/login?redirect=%2Fapp%3Ftab%3Done'


def test_browser_redirect_without_query():
    app = _app(_config())
    with _client(app, follow_redirects=False) as client:
        response = client.get('/app', headers={'Accept': 'text/html'})
    assert response.status_code == 302
    assert response.headers['location'] == '/_auth/login?redirect=%2Fapp'


def test_content_length_rejects_oversize_and_invalid_values():
    config = _config(max_body_size=10)
    manager = MagicMock()
    manager.verify_session.return_value = 'alice'
    app = _app(config, session_manager=manager)
    with _client(app) as client:
        assert client.post('/', headers={'Content-Length': '11'}).status_code == 413
        assert client.post('/', headers={'Content-Length': '-1'}).status_code == 413
        assert client.post('/', headers={'Content-Length': 'abc'}).status_code == 400


def test_valid_content_length_reaches_the_app():
    manager = MagicMock()
    manager.verify_session.return_value = 'alice'
    app = _app(_config(max_body_size=10), session_manager=manager)
    with _client(app) as client:
        response = client.post('/', content=b'hello')
    assert response.status_code == 200
    assert response.json()['user'] == 'alice'


def test_login_and_logout_paths_skip_auth():
    config = _config()
    app = FastAPI()
    app.add_middleware(
        LDAPAuthMiddleware,
        config=config,
        ldap_auth=SimpleNamespace(authenticate=AsyncMock(return_value=False)),
    )

    @app.get('/_auth/login')
    async def login():
        return {'ok': True}

    @app.post('/_auth/logout')
    async def logout():
        return {'ok': True}

    with _client(app) as client:
        assert client.get('/_auth/login').status_code == 200
        assert client.post('/_auth/logout').status_code == 200


def test_security_headers_preserve_existing_values():
    config = _config(secure_cookies=True)
    middleware = LDAPAuthMiddleware(FastAPI(), config=config, session_manager=MagicMock())
    response = Response(
        headers={
            'Content-Security-Policy': 'custom',
            'Permissions-Policy': 'custom',
            'Cross-Origin-Opener-Policy': 'custom',
        }
    )
    request = Request(
        {
            'type': 'http',
            'method': 'GET',
            'path': '/',
            'headers': [],
            'scheme': 'https',
            'server': ('example.com', 443),
            'client': ('127.0.0.1', 1234),
        }
    )
    middleware._add_security_headers(response, request)
    assert response.headers['Content-Security-Policy'] == 'custom'
    assert response.headers['Permissions-Policy'] == 'custom'
    assert response.headers['Cross-Origin-Opener-Policy'] == 'custom'


def test_secure_cookie_name_uses_host_prefix():
    middleware = LDAPAuthMiddleware(FastAPI(), config=_config(), session_manager=MagicMock())
    assert middleware._cookie_name == 'ldapgate_session'
    middleware.config.proxy.secure_cookies = True
    assert middleware._cookie_name == '__Host-ldapgate_session'


def test_add_ldap_auth_accepts_custom_template(tmp_path):
    template = tmp_path / 'login.html'
    template.write_text('<h1>{{ app_name }}</h1><form>{{ csrf_token }}</form>', encoding='utf-8')
    config = _config(app_name='Custom')
    app = FastAPI()
    manager = add_ldap_auth(app, config, template_path=str(template))
    with _client(app) as client:
        response = client.get('/_auth/login')
    assert manager is not None
    assert response.status_code == 200
    assert '<h1>Custom</h1>' in response.text


def test_middleware_static_path_can_skip_auth():
    config = _config(static_paths=['/health'])
    app = FastAPI()

    @app.get('/health')
    async def health():
        return {'ok': True}

    app.add_middleware(
        LDAPAuthMiddleware,
        config=config,
        ldap_auth=SimpleNamespace(authenticate=AsyncMock(return_value=False)),
    )
    with _client(app) as client:
        assert client.get('/health').status_code == 200


def test_default_session_manager_is_created():
    middleware = LDAPAuthMiddleware(FastAPI(), config=_config())
    assert isinstance(middleware.session_manager, SessionManager)
    assert isinstance(middleware._basic_auth_limiter, BasicAuthRateLimiter)


@pytest.mark.anyio
async def test_dispatch_without_client_uses_empty_address():
    config = _config()
    middleware = LDAPAuthMiddleware(
        FastAPI(),
        config=config,
        ldap_auth=SimpleNamespace(authenticate=AsyncMock(return_value=False)),
    )
    request = Request(
        {
            'type': 'http',
            'method': 'GET',
            'path': '/',
            'headers': [],
            'scheme': 'http',
            'server': ('example.com', 80),
            'client': None,
        }
    )

    async def call_next(_request):
        return Response('ok')

    manager = MagicMock()
    manager.verify_session.return_value = 'alice'
    middleware.session_manager = manager
    response = await middleware.dispatch(request, call_next)
    assert response.status_code == 200
    assert 'x-forwarded-for' not in request.headers


@pytest.mark.anyio
async def test_trusted_proxy_https_request_passes_transport_check():
    config = _config(secure_cookies=True, trusted_proxies=['127.0.0.1'])
    manager = MagicMock()
    manager.verify_session.return_value = 'alice'
    middleware = LDAPAuthMiddleware(
        FastAPI(),
        config=config,
        session_manager=manager,
        ldap_auth=SimpleNamespace(authenticate=AsyncMock(return_value=False)),
    )
    request = Request(
        {
            'type': 'http',
            'method': 'GET',
            'path': '/app',
            'headers': [(b'x-forwarded-proto', b'https')],
            'scheme': 'http',
            'server': ('example.com', 80),
            'client': ('127.0.0.1', 1234),
        }
    )

    async def call_next(_request):
        return Response('ok')

    response = await middleware.dispatch(request, call_next)
    assert response.status_code == 200
    assert request.headers['x-forwarded-proto'] == 'https'
