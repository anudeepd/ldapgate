"""Coverage for reverse-proxy routes, forwarding, and response safeguards."""

import base64
import re
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest
from fastapi import FastAPI, Request, Response
from starlette.testclient import TestClient

from ldapgate._auth_utils import BasicAuthRateLimiter
from ldapgate.config import LDAPConfig, LDAPSettings, ProxySettings
from ldapgate.proxy import (
    ProxyApp,
    _add_security_headers,
    _BodyTooLarge,
    _is_safe_origin,
    _is_safe_redirect,
    _is_safe_referer,
    _is_same_origin,
    _limited_response_stream,
    _limited_stream,
    _ResponseTooLarge,
    _set_session_cookie,
    create_login_router,
)

SECRET = 'a4f8c2e1b7d9e3f6a1b4c7d0e3f6a9b2c5d8e1f4a7b0c3d6e9f2a5b8c1d4e7'


def _config(**proxy_overrides) -> LDAPConfig:
    proxy = {
        'backend_url': 'http://localhost:8080',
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


def _auth(ok: bool = True):
    return SimpleNamespace(authenticate=AsyncMock(return_value=ok), close=MagicMock())


def _client(app: FastAPI, **kwargs) -> TestClient:
    kwargs.setdefault('backend_options', {'use_uvloop': True})
    return TestClient(app, **kwargs)


def _proxy(config: LDAPConfig | None = None, *, auth=None) -> ProxyApp:
    return ProxyApp(config or _config(), ldap_auth=auth or _auth())


def _form_token(client: TestClient) -> str:
    response = client.get('/_auth/login')
    match = re.search(r'name="csrf_token" value="([^"]+)"', response.text)
    assert match
    return match.group(1)


def _basic(username: str = 'alice', password: str = 'secret') -> str:
    return 'Basic ' + base64.b64encode(f'{username}:{password}'.encode()).decode()


def _endpoint(app: FastAPI, path: str, method: str):
    for route in app.routes:
        if getattr(route, 'path', None) == path and method in getattr(route, 'methods', set()):
            return route.endpoint
    raise AssertionError(f'{method} {path} not found')


def _request(path: str, body: bytes = b'', headers: dict[str, str] | None = None) -> Request:
    raw_headers = [(key.lower().encode(), value.encode()) for key, value in (headers or {}).items()]
    sent = False

    async def receive():
        nonlocal sent
        if not sent:
            sent = True
            return {'type': 'http.request', 'body': body, 'more_body': False}
        return {'type': 'http.disconnect'}

    return Request(
        {
            'type': 'http',
            'method': 'POST',
            'path': path,
            'raw_path': path.encode(),
            'query_string': b'',
            'headers': raw_headers,
            'scheme': 'http',
            'server': ('testserver', 80),
            'client': ('testclient', 1234),
        },
        receive,
    )


class _ScopeMutator:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope['type'] == 'http':
            self.mutate(scope)
        await self.app(scope, receive, send)


@pytest.mark.parametrize(
    ('url', 'expected'),
    [
        ('', False),
        ('safe', False),
        ('/safe', True),
        ('//evil.example', False),
        ('/\\evil.example', False),
        ('/path\\segment', False),
        ('/path/%2e%2e/secret', False),
        ('/path/%2fsecret', False),
    ],
)
def test_safe_redirect_boundaries(url, expected):
    assert _is_safe_redirect(url) is expected


@pytest.mark.parametrize(
    ('origin', 'host', 'expected'),
    [
        ('http://example.com', 'example.com', True),
        ('http://example.com:80', 'example.com', True),
        ('http://example.com', 'example.com:80', True),
        ('https://example.com:443', 'example.com', True),
        ('https://example.com', 'example.com:443', True),
        ('http://example.com:81', 'example.com', False),
        ('https://example.com', 'example.com:80', False),
        ('http://example.com:81', 'example.com:82', False),
        ('http://example.com:81', 'example.com:81', True),
        ('http://example.com', 'other.example', False),
        ('http://[::1]:8080', '[::1]:8080', True),
        ('not-a-url', 'example.com', False),
        ('http://example.com:bad', 'example.com', False),
        ('http://example.com', '', False),
    ],
)
def test_same_origin_rules(origin, host, expected):
    assert _is_same_origin(origin, host) is expected


def test_safe_origin_and_referer_reject_missing_or_untrusted_values():
    assert _is_safe_origin('', '') is False
    assert _is_safe_origin('http://example.com', 'bad/host') is False
    assert _is_safe_origin('http://example.com', 'example.com', ['other.example']) is False
    assert _is_safe_origin('', 'example.com') is False
    assert _is_safe_referer('', '') is False
    assert _is_safe_referer('http://example.com', 'bad/host') is False
    assert _is_safe_referer('http://example.com', 'example.com', ['other.example']) is False
    assert _is_safe_referer('', 'example.com') is False
    assert _is_safe_referer('not-a-url', 'example.com') is False
    assert _is_safe_referer('http://example.com', 'example.com:80') is True
    assert _is_safe_referer('http://example.com:80', 'example.com') is True
    assert _is_safe_referer('https://example.com', 'example.com:80') is False
    assert _is_safe_referer('http://example.com:81', 'example.com:82') is False
    assert _is_safe_referer('http://example.com:bad/path', 'example.com') is False
    assert _is_safe_referer('http://example.com', '') is False
    assert _is_safe_referer('http://example.com', ':') is False


def test_security_headers_add_nonce_and_hsts():
    config = _config(secure_cookies=True, hsts_max_age=600)
    response = _add_security_headers(Response(), nonce='nonce-value', config=config, scheme='https')
    assert "'nonce-nonce-value'" in response.headers['Content-Security-Policy']
    assert response.headers['Cross-Origin-Opener-Policy'] == 'same-origin'
    assert response.headers['Strict-Transport-Security'] == 'max-age=600; includeSubDomains'


def test_security_headers_preserve_existing_values():
    response = Response(
        headers={
            'Content-Security-Policy': 'custom',
            'Cross-Origin-Opener-Policy': 'custom',
        }
    )
    config = _config(secure_cookies=True)
    _add_security_headers(response, nonce='ignored', config=config, scheme='https')
    assert response.headers['Content-Security-Policy'] == 'custom'
    assert response.headers['Cross-Origin-Opener-Policy'] == 'custom'


def test_session_cookie_includes_expiry_and_partitioning_when_supported():
    response = MagicMock()
    signature = SimpleNamespace(parameters={'partitioned': object()})
    with patch('ldapgate.proxy.inspect.signature', return_value=signature):
        _set_session_cookie(
            response,
            key='__Host-ldapgate_session',
            value='token',
            max_age=0,
            secure=True,
            samesite='lax',
            expires=0,
        )
    kwargs = response.set_cookie.call_args.kwargs
    assert kwargs['expires'] == 0
    assert kwargs['partitioned'] is True
    assert kwargs['secure'] is True


@pytest.mark.anyio
async def test_limited_stream_yields_until_the_limit():
    class Body:
        async def stream(self):
            yield b'abc'
            yield b'def'

    chunks = [chunk async for chunk in _limited_stream(Body(), 10)]
    assert chunks == [b'abc', b'def']

    with pytest.raises(_BodyTooLarge):
        [chunk async for chunk in _limited_stream(Body(), 5)]


@pytest.mark.anyio
async def test_limited_response_stream_closes_on_oversize():
    class Backend:
        def __init__(self):
            self.closed = False

        async def aiter_bytes(self):
            yield b'abc'
            yield b'def'

        async def aclose(self):
            self.closed = True

    normal = Backend()
    chunks = [chunk async for chunk in _limited_response_stream(normal, 10)]
    assert chunks == [b'abc', b'def']

    oversized = Backend()
    with pytest.raises(_ResponseTooLarge):
        [chunk async for chunk in _limited_response_stream(oversized, 5)]
    assert oversized.closed is True


def test_proxy_initialization_accepts_shared_rate_limit_state(tmp_path):
    config = _config(secure_cookies=True, rate_limit_state_path=str(tmp_path / 'limits.json'))
    proxy = _proxy(config)
    assert proxy.app is not None


def test_missing_bundled_template_uses_inline_fallback(monkeypatch, tmp_path):
    monkeypatch.setattr('ldapgate.proxy._TEMPLATES_DIR', tmp_path)
    proxy = _proxy()
    with _client(proxy.get_app()) as client:
        response = client.get('/_auth/login')
    assert response.status_code == 200
    assert 'LDAPGate' in response.text
    assert 'csrf_token' in response.text


def test_login_get_requires_https_when_secure_cookies_are_enabled():
    proxy = _proxy(_config(secure_cookies=True))
    with _client(proxy.get_app()) as client:
        response = client.get('/_auth/login')
    assert response.status_code == 421


def test_login_post_requires_https_when_secure_cookies_are_enabled():
    proxy = _proxy(_config(secure_cookies=True))
    with _client(proxy.get_app()) as client:
        response = client.post('/_auth/login', data={})
    assert response.status_code == 421


def test_login_post_rejects_cross_origin():
    proxy = _proxy()
    with _client(proxy.get_app()) as client:
        token = _form_token(client)
        response = client.post(
            '/_auth/login',
            data={'csrf_token': token, 'username': 'alice', 'password': 'secret'},
            headers={'Origin': 'http://evil.example', 'Referer': 'http://evil.example/login', 'Host': 'testserver'},
        )
    assert response.status_code == 403


def test_login_post_rejects_invalid_csrf():
    proxy = _proxy()
    with _client(proxy.get_app()) as client:
        response = client.post(
            '/_auth/login',
            data={'csrf_token': 'bad', 'username': 'alice', 'password': 'secret'},
            headers={'Origin': 'http://testserver', 'Referer': 'http://testserver/_auth/login', 'Host': 'testserver'},
        )
    assert response.status_code == 200
    assert 'Invalid form submission' in response.text


def test_login_post_reports_missing_credentials():
    proxy = _proxy()
    with _client(proxy.get_app()) as client:
        token = _form_token(client)
        response = client.post(
            '/_auth/login',
            data={'csrf_token': token, 'username': '', 'password': ''},
            headers={'Origin': 'http://testserver', 'Referer': 'http://testserver/_auth/login', 'Host': 'testserver'},
        )
    assert response.status_code == 200
    assert 'Username and password required' in response.text


def test_login_post_reports_invalid_credentials():
    proxy = _proxy(auth=_auth(False))
    with _client(proxy.get_app()) as client:
        token = _form_token(client)
        response = client.post(
            '/_auth/login',
            data={'csrf_token': token, 'username': 'alice', 'password': 'wrong'},
            headers={'Origin': 'http://testserver', 'Referer': 'http://testserver/_auth/login', 'Host': 'testserver'},
        )
    assert response.status_code == 200
    assert 'Invalid username or password' in response.text


def test_login_post_reports_lockout():
    proxy = _proxy()
    proxy._basic_auth_limiter = BasicAuthRateLimiter(max_failures=1, window_seconds=300, lockout_seconds=60)
    proxy._basic_auth_limiter.record_failure('testclient', 'alice')
    with _client(proxy.get_app()) as client:
        token = _form_token(client)
        response = client.post(
            '/_auth/login',
            data={'csrf_token': token, 'username': 'alice', 'password': 'secret'},
            headers={'Origin': 'http://testserver', 'Referer': 'http://testserver/_auth/login', 'Host': 'testserver'},
        )
    assert response.status_code == 200
    assert 'Too many failed attempts' in response.text


def test_login_post_success_revokes_old_cookie_and_sets_session():
    proxy = _proxy()
    with _client(proxy.get_app(), follow_redirects=False) as client:
        token = _form_token(client)
        client.cookies.set('ldapgate_session', 'old-cookie')
        with patch.object(proxy.session_manager, 'revoke_session') as revoke:
            response = client.post(
                '/_auth/login',
                data={'csrf_token': token, 'username': 'alice', 'password': 'secret', 'redirect': '/app'},
                headers={
                    'Origin': 'http://testserver',
                    'Referer': 'http://testserver/_auth/login',
                    'Host': 'testserver',
                    'User-Agent': 'test-agent',
                },
            )
    assert response.status_code == 302
    assert response.headers['location'] == '/app'
    assert response.headers['set-cookie'].startswith('ldapgate_session=')
    revoke.assert_called_once_with('old-cookie')


def test_login_post_success_without_an_old_cookie():
    proxy = _proxy()
    with _client(proxy.get_app(), follow_redirects=False) as client:
        token = _form_token(client)
        response = client.post(
            '/_auth/login',
            data={'csrf_token': token, 'username': 'alice', 'password': 'secret'},
            headers={'Origin': 'http://testserver', 'Referer': 'http://testserver/_auth/login', 'Host': 'testserver'},
        )
    assert response.status_code == 302
    assert response.headers['location'] == '/'


def test_login_post_ignores_invalid_content_length():
    proxy = _proxy()
    with _client(proxy.get_app()) as client:
        response = client.post(
            '/_auth/login',
            content=b'csrf_token=bad',
            headers={
                'Content-Length': 'not-a-number',
                'Content-Type': 'application/x-www-form-urlencoded',
                'Origin': 'http://testserver',
                'Referer': 'http://testserver/_auth/login',
                'Host': 'testserver',
            },
        )
    assert response.status_code == 200


def test_login_post_resets_unsafe_redirect():
    proxy = _proxy()
    with _client(proxy.get_app(), follow_redirects=False) as client:
        token = _form_token(client)
        response = client.post(
            '/_auth/login',
            data={
                'csrf_token': token,
                'username': 'alice',
                'password': 'secret',
                'redirect': '//evil.example',
            },
            headers={'Origin': 'http://testserver', 'Referer': 'http://testserver/_auth/login', 'Host': 'testserver'},
        )
    assert response.status_code == 302
    assert response.headers['location'] == '/'


@pytest.mark.anyio
async def test_login_post_without_content_length():
    proxy = _proxy()
    with _client(proxy.get_app()) as client:
        token = _form_token(client)
    body = f'csrf_token={token}&username=alice&password=secret'.encode()
    request = _request(
        '/_auth/login',
        body,
        {
            'Content-Type': 'application/x-www-form-urlencoded',
            'Origin': 'http://testserver',
            'Referer': 'http://testserver/_auth/login',
            'Host': 'testserver',
        },
    )
    response = await _endpoint(proxy.get_app(), '/_auth/login', 'POST')(request)
    assert response.status_code == 302


def test_login_post_truncates_oversized_form_bodies():
    proxy = _proxy()
    with _client(proxy.get_app()) as client:
        token = _form_token(client)
        response = client.post(
            '/_auth/login',
            content=b'x' * 70000,
            headers={
                'Content-Type': 'application/x-www-form-urlencoded',
                'Content-Length': '70000',
                'Origin': 'http://testserver',
                'Referer': 'http://testserver/_auth/login',
                'Host': 'testserver',
                'Cookie': f'csrf={token}',
            },
        )
    assert response.status_code == 413


def test_logout_requires_https_when_secure_cookies_are_enabled():
    proxy = _proxy(_config(secure_cookies=True))
    with _client(proxy.get_app()) as client:
        response = client.post('/_auth/logout')
    assert response.status_code == 421


def test_logout_rejects_bad_referer():
    proxy = _proxy()
    with _client(proxy.get_app()) as client:
        response = client.post(
            '/_auth/logout',
            headers={
                'Origin': 'http://testserver',
                'Referer': 'http://evil.example/login',
                'Host': 'testserver',
            },
        )
    assert response.status_code == 403


def test_logout_revokes_cookie_and_redirects():
    proxy = _proxy()
    with _client(proxy.get_app(), follow_redirects=False) as client:
        client.cookies.set('ldapgate_session', 'cookie-value')
        with patch.object(proxy.session_manager, 'revoke_session') as revoke:
            response = client.post(
                '/_auth/logout',
                headers={
                    'Origin': 'http://testserver',
                    'Referer': 'http://testserver/_auth/login',
                    'Host': 'testserver',
                },
            )
    assert response.status_code == 302
    assert response.headers['location'] == '/_auth/login'
    revoke.assert_called_once_with('cookie-value')


def test_health_requires_https_when_secure_cookies_are_enabled():
    proxy = _proxy(_config(secure_cookies=True))
    with _client(proxy.get_app()) as client:
        response = client.get('/_auth/health')
    assert response.status_code == 421


def test_health_reports_lockout():
    proxy = _proxy()
    proxy._basic_auth_limiter = BasicAuthRateLimiter(max_failures=1, window_seconds=300, lockout_seconds=60)
    proxy._basic_auth_limiter.record_failure('testclient')
    with _client(proxy.get_app()) as client:
        response = client.get('/_auth/health')
    assert response.status_code == 429


def test_health_returns_ok_for_authenticated_session():
    proxy = _proxy()
    with (
        _client(proxy.get_app()) as client,
        patch.object(proxy.session_manager, 'verify_session', return_value='alice'),
    ):
        response = client.get('/_auth/health')
    assert response.status_code == 200
    assert response.text == 'OK'


def test_proxy_requires_https_when_secure_cookies_are_enabled():
    proxy = _proxy(_config(secure_cookies=True))
    with _client(proxy.get_app()) as client:
        response = client.get('/app')
    assert response.status_code == 421


def test_proxy_allows_https_when_secure_cookies_are_enabled():
    proxy = _proxy(_config(secure_cookies=True))
    with _client(proxy.get_app(), base_url='https://testserver') as client:
        client.app.state.http_client = _mock_client(_backend_response(b'ok'))
        with patch.object(proxy.session_manager, 'verify_session', return_value='alice'):
            response = client.get('/app')
    assert response.status_code == 200


def test_proxy_redirects_browser_to_login_without_query():
    proxy = _proxy()
    with _client(proxy.get_app(), follow_redirects=False) as client:
        response = client.get('/app', headers={'Accept': 'text/html'})
    assert response.status_code == 302
    assert response.headers['location'] == '/_auth/login?redirect=%2Fapp'


def test_proxy_redirects_browser_to_login_with_query():
    proxy = _proxy()
    with _client(proxy.get_app(), follow_redirects=False) as client:
        response = client.get('/app?tab=one', headers={'Accept': 'text/html'})
    assert response.status_code == 302
    assert response.headers['location'] == '/_auth/login?redirect=%2Fapp%3Ftab%3Done'


def test_proxy_basic_auth_lockout_returns_401():
    proxy = _proxy()
    proxy._basic_auth_limiter = BasicAuthRateLimiter(max_failures=1, window_seconds=300, lockout_seconds=60)
    proxy._basic_auth_limiter.record_failure('testclient', 'alice')
    with _client(proxy.get_app()) as client:
        response = client.get('/app', headers={'Authorization': _basic()})
    assert response.status_code == 401


def test_proxy_basic_auth_cache_hit_skips_ldap():
    auth = _auth(True)
    proxy = _proxy(auth=auth)
    with _client(proxy.get_app()) as client:
        backend = _backend_response(b'ok')
        client.app.state.http_client = _mock_client(backend)
        first = client.get('/app', headers={'Authorization': _basic()})
        second = client.get('/app', headers={'Authorization': _basic()})
    assert first.status_code == second.status_code == 200
    assert auth.authenticate.await_count == 1


def test_proxy_basic_auth_failure_returns_401():
    auth = _auth(False)
    proxy = _proxy(auth=auth)
    with _client(proxy.get_app()) as client:
        response = client.get('/app', headers={'Authorization': _basic()})
    assert response.status_code == 401
    assert auth.authenticate.await_count == 1


def test_proxy_malformed_basic_auth_returns_401():
    proxy = _proxy()
    with _client(proxy.get_app()) as client:
        response = client.get('/app', headers={'Authorization': 'Basic !!!'})
    assert response.status_code == 401


def _backend_response(
    body: bytes = b'',
    *,
    status: int = 200,
    headers: dict[str, str] | None = None,
    chunks: list[bytes] | None = None,
) -> MagicMock:
    response = MagicMock()
    response.content = body
    response.status_code = status
    response.headers = headers or {}
    response.aclose = AsyncMock()

    async def aiter_bytes():
        for chunk in chunks if chunks is not None else [body]:
            yield chunk

    response.aiter_bytes = aiter_bytes
    return response


def _mock_client(response: MagicMock) -> MagicMock:
    client = MagicMock()
    client.build_request = MagicMock(return_value=MagicMock())
    client.send = AsyncMock(return_value=response)
    client.aclose = AsyncMock()
    return client


def test_proxy_forwards_headers_and_filters_cookies():
    proxy = _proxy(_config(user_header='X-Authenticated-User'))
    with _client(proxy.get_app()) as client:
        backend = _backend_response(b'ok')
        client.app.state.http_client = _mock_client(backend)
        with patch.object(proxy.session_manager, 'verify_session', return_value='alice'):
            response = client.get(
                '/app?tab=one',
                headers={
                    'Cookie': 'ldapgate_session=secret; theme=dark',
                    'X-Forwarded-For': '203.0.113.10',
                    'Host': 'public.example',
                },
            )
    assert response.status_code == 200
    request = client.app.state.http_client.build_request.call_args
    headers = request.kwargs['headers']
    assert headers['X-Authenticated-User'] == 'alice'
    assert headers['cookie'] == 'theme=dark'
    assert headers['X-Forwarded-For'] == 'testclient'
    assert headers['X-Forwarded-Host'] == 'public.example'
    assert headers['X-Forwarded-Proto'] == 'http'
    assert request.kwargs['url'] == 'http://localhost:8080/app?tab=one'


def test_proxy_removes_session_only_cookie_header():
    proxy = _proxy()
    with _client(proxy.get_app()) as client:
        client.app.state.http_client = _mock_client(_backend_response(b'ok'))
        with patch.object(proxy.session_manager, 'verify_session', return_value='alice'):
            response = client.get('/app', headers={'Cookie': 'ldapgate_session=secret'})
    assert response.status_code == 200
    headers = client.app.state.http_client.build_request.call_args.kwargs['headers']
    assert 'cookie' not in headers


def test_proxy_does_not_forward_untrusted_host():
    proxy = _proxy(_config(trusted_hosts=['allowed.example']))
    with _client(proxy.get_app()) as client:
        backend = _backend_response(b'ok')
        client.app.state.http_client = _mock_client(backend)
        with patch.object(proxy.session_manager, 'verify_session', return_value='alice'):
            response = client.get('/app', headers={'Host': 'blocked.example'})
    assert response.status_code == 200
    headers = client.app.state.http_client.build_request.call_args.kwargs['headers']
    assert 'X-Forwarded-Host' not in headers


def test_proxy_rejects_literal_and_encoded_traversal():
    proxy = _proxy()
    with _client(proxy.get_app()) as client:
        client.app.state.http_client = _mock_client(_backend_response(b'ok'))
        with patch.object(proxy.session_manager, 'verify_session', return_value='alice'):
            literal = client.get('/..%2Fsecret')
            encoded = client.get('/%2e%2e/secret')
    assert literal.status_code == 403
    assert encoded.status_code == 403


def test_proxy_maps_request_stream_overflow_to_413():
    proxy = _proxy()
    with _client(proxy.get_app()) as client:
        client.app.state.http_client = _mock_client(_backend_response(b'ok'))
        with (
            patch.object(proxy.session_manager, 'verify_session', return_value='alice'),
            patch('ldapgate.proxy._limited_stream', side_effect=_BodyTooLarge),
        ):
            response = client.post('/app', content=b'body')
    assert response.status_code == 413


def test_proxy_empty_content_length_uses_empty_body():
    proxy = _proxy()
    with _client(proxy.get_app()) as client:
        client.app.state.http_client = _mock_client(_backend_response(b'ok'))
        with patch.object(proxy.session_manager, 'verify_session', return_value='alice'):
            response = client.post('/app', content=b'')
    assert response.status_code == 200
    assert client.app.state.http_client.build_request.call_args.kwargs['content'] == b''


def test_proxy_rejects_oversized_backend_response():
    proxy = _proxy(_config(max_response_size=10))
    with _client(proxy.get_app()) as client:
        backend = _backend_response(b'01234567890', headers={'content-length': '11'})
        client.app.state.http_client = _mock_client(backend)
        with patch.object(proxy.session_manager, 'verify_session', return_value='alice'):
            response = client.get('/app')
    assert response.status_code == 502
    assert response.text == 'Backend response too large'
    backend.aclose.assert_awaited_once()


def test_proxy_ignores_invalid_backend_content_length():
    proxy = _proxy()
    with _client(proxy.get_app()) as client:
        backend = _backend_response(b'ok', headers={'content-length': 'invalid'})
        client.app.state.http_client = _mock_client(backend)
        with patch.object(proxy.session_manager, 'verify_session', return_value='alice'):
            response = client.get('/app')
    assert response.status_code == 200


def test_proxy_strips_unsafe_redirect_headers_and_refresh():
    proxy = _proxy()
    with _client(proxy.get_app()) as client:
        backend = _backend_response(
            b'ok',
            headers={
                'location': 'https://evil.example/phish',
                'destination': 'https://evil.example/file',
                'refresh': '0;url=https://evil.example',
            },
        )
        client.app.state.http_client = _mock_client(backend)
        with patch.object(proxy.session_manager, 'verify_session', return_value='alice'):
            response = client.get('/app')
    assert 'location' not in response.headers
    assert 'destination' not in response.headers
    assert 'refresh' not in response.headers


def test_proxy_rewrites_safe_destination_header():
    proxy = _proxy()
    with _client(proxy.get_app()) as client:
        backend = _backend_response(
            b'ok',
            headers={'destination': 'http://localhost:8080/files/item'},
        )
        client.app.state.http_client = _mock_client(backend)
        with patch.object(proxy.session_manager, 'verify_session', return_value='alice'):
            response = client.get('/app')
    assert response.headers['destination'] == '/files/item'


def test_rewrite_location_keeps_external_values():
    proxy = _proxy()
    assert proxy._rewrite_location('https://other.example/path') == 'https://other.example/path'


def test_create_login_router_uses_custom_template(tmp_path):
    template = tmp_path / 'login.html'
    template.write_text('<h1>{{ app_name }}</h1>', encoding='utf-8')
    app = FastAPI()
    app.include_router(create_login_router(_config(app_name='Custom'), ldap_auth=_auth(), template_path=template))
    with _client(app) as client:
        response = client.get('/_auth/login')
    assert response.status_code == 200
    assert '<h1>Custom</h1>' in response.text


def test_create_login_router_get_requires_https():
    app = FastAPI()
    app.include_router(create_login_router(_config(secure_cookies=True), ldap_auth=_auth()))
    with _client(app) as client:
        response = client.get('/_auth/login')
    assert response.status_code == 421


def test_create_login_router_post_requires_https():
    app = FastAPI()
    app.include_router(create_login_router(_config(secure_cookies=True), ldap_auth=_auth()))
    with _client(app) as client:
        response = client.post('/_auth/login', data={})
    assert response.status_code == 421


def test_create_login_router_rejects_cross_origin():
    app = FastAPI()
    app.include_router(create_login_router(_config(), ldap_auth=_auth()))
    with _client(app) as client:
        response = client.post(
            '/_auth/login',
            data={},
            headers={'Origin': 'http://evil.example', 'Referer': 'http://evil.example/login', 'Host': 'testserver'},
        )
    assert response.status_code == 403


def test_create_login_router_rejects_oversized_form():
    app = FastAPI()
    app.include_router(create_login_router(_config(), ldap_auth=_auth()))
    with _client(app) as client:
        response = client.post(
            '/_auth/login',
            content=b'x' * 70000,
            headers={
                'Content-Type': 'application/x-www-form-urlencoded',
                'Content-Length': '70000',
                'Origin': 'http://testserver',
                'Referer': 'http://testserver/_auth/login',
                'Host': 'testserver',
            },
        )
    assert response.status_code == 413


def test_create_login_router_rejects_invalid_csrf():
    app = FastAPI()
    app.include_router(create_login_router(_config(), ldap_auth=_auth()))
    with _client(app) as client:
        response = client.post(
            '/_auth/login',
            data={'csrf_token': 'bad'},
            headers={'Origin': 'http://testserver', 'Referer': 'http://testserver/_auth/login', 'Host': 'testserver'},
        )
    assert response.status_code == 200
    assert 'Invalid form submission' in response.text


def test_create_login_router_ignores_invalid_content_length():
    app = FastAPI()
    app.include_router(create_login_router(_config(), ldap_auth=_auth()))
    with _client(app) as client:
        response = client.post(
            '/_auth/login',
            content=b'csrf_token=bad',
            headers={
                'Content-Length': 'not-a-number',
                'Content-Type': 'application/x-www-form-urlencoded',
                'Origin': 'http://testserver',
                'Referer': 'http://testserver/_auth/login',
                'Host': 'testserver',
            },
        )
    assert response.status_code == 200


@pytest.mark.anyio
async def test_create_login_router_post_without_content_length():
    manager = MagicMock()
    manager.validate_csrf_token.return_value = True
    manager.create_session.return_value = 'new-cookie'
    app = FastAPI()
    app.include_router(create_login_router(_config(), ldap_auth=_auth(), session_manager=manager))
    request = _request(
        '/_auth/login',
        b'csrf_token=token&username=alice&password=secret',
        {
            'Content-Type': 'application/x-www-form-urlencoded',
            'Origin': 'http://testserver',
            'Referer': 'http://testserver/_auth/login',
            'Host': 'testserver',
        },
    )
    response = await _endpoint(app, '/_auth/login', 'POST')(request)
    assert response.status_code == 302


def test_create_login_router_resets_unsafe_redirect():
    manager = MagicMock()
    manager.validate_csrf_token.return_value = True
    manager.create_session.return_value = 'new-cookie'
    app = FastAPI()
    app.include_router(create_login_router(_config(), ldap_auth=_auth(), session_manager=manager))
    with _client(app, follow_redirects=False) as client:
        response = client.post(
            '/_auth/login',
            data={
                'csrf_token': 'token',
                'username': 'alice',
                'password': 'secret',
                'redirect': '//evil.example',
            },
            headers={'Origin': 'http://testserver', 'Referer': 'http://testserver/_auth/login', 'Host': 'testserver'},
        )
    assert response.status_code == 302
    assert response.headers['location'] == '/'


def test_create_login_router_reports_lockout_and_missing_credentials():
    limiter = BasicAuthRateLimiter(max_failures=1, window_seconds=300, lockout_seconds=60)
    limiter.record_failure('testclient', 'alice')
    app = FastAPI()
    app.include_router(create_login_router(_config(), ldap_auth=_auth(), rate_limiter=limiter))
    with _client(app) as client:
        token = _form_token(client)
        locked = client.post(
            '/_auth/login',
            data={'csrf_token': token, 'username': 'alice', 'password': 'secret'},
            headers={'Origin': 'http://testserver', 'Referer': 'http://testserver/_auth/login', 'Host': 'testserver'},
        )
    assert 'Too many failed attempts' in locked.text

    app = FastAPI()
    app.include_router(create_login_router(_config(), ldap_auth=_auth()))
    with _client(app) as client:
        token = _form_token(client)
        missing = client.post(
            '/_auth/login',
            data={'csrf_token': token, 'username': '', 'password': ''},
            headers={'Origin': 'http://testserver', 'Referer': 'http://testserver/_auth/login', 'Host': 'testserver'},
        )
    assert 'Username and password required' in missing.text


def test_create_login_router_reports_invalid_credentials():
    app = FastAPI()
    app.include_router(create_login_router(_config(), ldap_auth=_auth(False)))
    with _client(app) as client:
        token = _form_token(client)
        response = client.post(
            '/_auth/login',
            data={'csrf_token': token, 'username': 'alice', 'password': 'wrong'},
            headers={'Origin': 'http://testserver', 'Referer': 'http://testserver/_auth/login', 'Host': 'testserver'},
        )
    assert 'Invalid username or password' in response.text


def test_create_login_router_success_revokes_old_cookie():
    manager = MagicMock()
    manager.generate_csrf_token.return_value = 'token'
    manager.validate_csrf_token.return_value = True
    manager.create_session.return_value = 'new-cookie'
    app = FastAPI()
    app.include_router(create_login_router(_config(), ldap_auth=_auth(), session_manager=manager))
    with _client(app, follow_redirects=False) as client:
        client.cookies.set('ldapgate_session', 'old-cookie')
        response = client.post(
            '/_auth/login',
            data={'csrf_token': 'token', 'username': 'alice', 'password': 'secret'},
            headers={
                'Origin': 'http://testserver',
                'Referer': 'http://testserver/_auth/login',
                'Host': 'testserver',
                'User-Agent': 'test-agent',
            },
        )
    assert response.status_code == 302
    manager.revoke_session.assert_called_once_with('old-cookie')
    manager.create_session.assert_called_once()


def test_create_login_router_logout_requires_https_and_valid_origin():
    app = FastAPI()
    app.include_router(create_login_router(_config(secure_cookies=True), ldap_auth=_auth()))
    with _client(app) as client:
        assert client.post('/_auth/logout').status_code == 421

    app = FastAPI()
    app.include_router(create_login_router(_config(), ldap_auth=_auth()))
    with _client(app) as client:
        bad_origin = client.post(
            '/_auth/logout',
            headers={'Origin': 'http://evil.example', 'Referer': 'http://evil.example/login', 'Host': 'testserver'},
        )
        bad_referer = client.post(
            '/_auth/logout',
            headers={'Origin': 'http://testserver', 'Referer': 'http://evil.example/login', 'Host': 'testserver'},
        )
    assert bad_origin.status_code == 403
    assert bad_referer.status_code == 403


def test_create_login_router_logout_clears_session():
    manager = MagicMock()
    app = FastAPI()
    app.include_router(create_login_router(_config(), ldap_auth=_auth(), session_manager=manager))
    with _client(app, follow_redirects=False) as client:
        client.cookies.set('ldapgate_session', 'cookie-value')
        response = client.post(
            '/_auth/logout',
            headers={'Origin': 'http://testserver', 'Referer': 'http://testserver/_auth/login', 'Host': 'testserver'},
        )
    assert response.status_code == 302
    manager.revoke_session.assert_called_once_with('cookie-value')


def test_create_login_router_uses_inline_template_when_bundled_missing(monkeypatch, tmp_path):
    monkeypatch.setattr('ldapgate.proxy._TEMPLATES_DIR', tmp_path)
    app = FastAPI()
    app.include_router(create_login_router(_config(), ldap_auth=_auth()))
    with _client(app) as client:
        response = client.get('/_auth/login')
    assert response.status_code == 200
    assert 'LDAPGate' in response.text


def test_proxy_maps_backend_request_errors_to_502():
    proxy = _proxy()
    with _client(proxy.get_app()) as client:
        client.app.state.http_client = MagicMock()
        client.app.state.http_client.build_request.return_value = MagicMock()
        client.app.state.http_client.send = AsyncMock(side_effect=httpx.ConnectError('down'))
        client.app.state.http_client.aclose = AsyncMock()
        with patch.object(proxy.session_manager, 'verify_session', return_value='alice'):
            response = client.get('/app')
    assert response.status_code == 502


def test_proxy_handles_missing_client_address():
    proxy = _proxy()
    with _client(proxy.get_app()) as client:
        client.app.state.http_client = _mock_client(_backend_response(b'ok'))
        with (
            patch.object(proxy.session_manager, 'verify_session', return_value='alice'),
            patch('ldapgate.proxy.get_client_ip', return_value='unknown'),
        ):
            response = client.get('/app')
    assert response.status_code == 200


def test_proxy_forwards_client_without_ip():
    proxy = _proxy()
    with _client(proxy.get_app()) as client:
        client.app.state.http_client = _mock_client(_backend_response(b'ok'))
        with (
            patch.object(proxy.session_manager, 'verify_session', return_value='alice'),
            patch('ldapgate.proxy._get_request_scheme', return_value='http'),
        ):
            response = client.get('/app')
    assert response.status_code == 200


def test_proxy_raw_path_decode_failure_falls_back():
    class BadRawPath(bytes):
        def decode(self, *_args, **_kwargs):
            raise UnicodeDecodeError('utf-8', b'x', 0, 1, 'invalid')

    class RawPath(_ScopeMutator):
        def mutate(self, scope):
            scope['raw_path'] = BadRawPath(b'/app')

    proxy = _proxy()
    app = RawPath(proxy.get_app())
    with _client(app) as client:
        proxy.app.state.http_client = _mock_client(_backend_response(b'ok'))
        with patch.object(proxy.session_manager, 'verify_session', return_value='alice'):
            response = client.get('/app')
    assert response.status_code == 200
    request = proxy.app.state.http_client.build_request.call_args
    assert request.kwargs['url'] == 'http://localhost:8080/app'


def test_proxy_handles_request_without_client_address():
    class NoClient(_ScopeMutator):
        def mutate(self, scope):
            scope['client'] = None

    proxy = _proxy()
    with _client(NoClient(proxy.get_app())) as client:
        proxy.app.state.http_client = _mock_client(_backend_response(b'ok'))
        with patch.object(proxy.session_manager, 'verify_session', return_value='alice'):
            response = client.get('/app')
    assert response.status_code == 200
    headers = proxy.app.state.http_client.build_request.call_args.kwargs['headers']
    assert 'X-Forwarded-For' not in headers


def test_proxy_handles_missing_raw_path():
    class NoRawPath(_ScopeMutator):
        def mutate(self, scope):
            scope['raw_path'] = None

    proxy = _proxy()
    with _client(NoRawPath(proxy.get_app())) as client:
        proxy.app.state.http_client = _mock_client(_backend_response(b'ok'))
        with patch.object(proxy.session_manager, 'verify_session', return_value='alice'):
            response = client.get('/app')
    assert response.status_code == 200
    assert proxy.app.state.http_client.build_request.call_args.kwargs['url'] == 'http://localhost:8080/app'


def test_proxy_accepts_valid_backend_content_length():
    proxy = _proxy()
    with _client(proxy.get_app()) as client:
        backend = _backend_response(b'ok', headers={'content-length': '2'})
        client.app.state.http_client = _mock_client(backend)
        with patch.object(proxy.session_manager, 'verify_session', return_value='alice'):
            response = client.get('/app')
    assert response.status_code == 200
    assert response.text == 'ok'


def test_create_login_router_uses_default_session_manager():
    router = create_login_router(_config(), ldap_auth=_auth())
    assert router is not None


def test_proxy_rewrite_location_uses_backend_prefix():
    proxy = _proxy()
    assert proxy._rewrite_location('http://localhost:8080/path') == '/path'


def test_proxy_get_app_returns_the_app():
    proxy = _proxy()
    assert proxy.get_app() is proxy.app
