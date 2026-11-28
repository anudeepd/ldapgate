"""Coverage tests for shared Basic auth and rate-limit utilities."""

import base64
import json
import time
from collections import defaultdict
from types import SimpleNamespace

import pytest

from ldapgate import _auth_utils
from ldapgate._auth_utils import (
    BasicAuthRateLimiter,
    BasicAuthSuccessCache,
    _get_request_scheme,
    _is_ip_in_networks,
    _is_safe_host,
    _is_trusted_host,
    _username_log,
    get_client_ip,
    parse_basic_auth,
)


class _Clock:
    """Controllable clock for rate-limit windows."""

    def __init__(self, value: float = 1000.0) -> None:
        self.value = value

    def monotonic(self) -> float:
        return self.value

    def time(self) -> float:
        return self.value


def _patch_clock(monkeypatch, value: float = 1000.0) -> _Clock:
    clock = _Clock(value)
    monkeypatch.setattr(_auth_utils, 'time', clock)
    return clock


def _request(host: str = '10.0.0.1', headers: dict | None = None, with_client: bool = True):
    return SimpleNamespace(
        client=SimpleNamespace(host=host) if with_client else None,
        headers=headers or {},
    )


def _write_state(tmp_path, content: bytes) -> str:
    path = tmp_path / 'rate-limit.json'
    path.write_bytes(content)
    path.chmod(0o600)
    return str(path)


def test_is_ip_in_networks_rejects_invalid_ip():
    assert _is_ip_in_networks('not-an-ip', ['10.0.0.0/8']) is False


def test_is_ip_in_networks_skips_invalid_entries_then_matches():
    assert _is_ip_in_networks('10.1.2.3', ['bad/99', 'nope', '10.0.0.0/8']) is True


def test_is_ip_in_networks_matches_exact_address():
    assert _is_ip_in_networks('10.0.0.1', ['192.168.0.0/16', '10.0.0.1']) is True


def test_is_ip_in_networks_returns_false_when_nothing_matches():
    assert _is_ip_in_networks('192.168.1.1', ['10.0.0.0/8', '10.0.0.1', 'bad/99']) is False


def test_get_client_ip_returns_unknown_without_client():
    assert get_client_ip(_request(with_client=False)) == 'unknown'


def test_get_client_ip_without_trusted_proxies_uses_direct_peer():
    assert get_client_ip(_request('203.0.113.9')) == '203.0.113.9'
    assert get_client_ip(_request('203.0.113.9'), trusted_proxies=[]) == '203.0.113.9'


def test_get_client_ip_untrusted_peer_ignores_forwarded_header():
    request = _request('203.0.113.9', {'x-forwarded-for': '198.51.100.7'})
    assert get_client_ip(request, ['10.0.0.0/8']) == '203.0.113.9'


def test_get_client_ip_walks_forwarded_chain_right_to_left():
    request = _request('10.0.0.2', {'x-forwarded-for': '198.51.100.7, 10.0.0.3, '})
    assert get_client_ip(request, ['10.0.0.0/8']) == '198.51.100.7'


def test_get_client_ip_trusted_peer_without_forwarded_header():
    assert get_client_ip(_request('10.0.0.2'), ['10.0.0.0/8']) == '10.0.0.2'


def test_get_client_ip_falls_back_when_whole_chain_is_trusted():
    request = _request('10.0.0.2', {'x-forwarded-for': '10.0.0.3, 10.0.0.4'})
    assert get_client_ip(request, ['10.0.0.0/8']) == '10.0.0.2'


def test_get_request_scheme_uses_direct_scheme_without_trusted_proxy():
    request = SimpleNamespace(client=None, headers={}, url=SimpleNamespace(scheme='https'))
    assert _get_request_scheme(request, ['10.0.0.0/8']) == 'https'

    request = SimpleNamespace(
        client=SimpleNamespace(host='203.0.113.9'),
        headers={'x-forwarded-proto': 'https'},
        url=SimpleNamespace(scheme='http'),
    )
    assert _get_request_scheme(request, ['10.0.0.0/8']) == 'http'


def test_get_request_scheme_trusts_forwarded_proto_from_trusted_proxy():
    request = SimpleNamespace(
        client=SimpleNamespace(host='10.0.0.2'),
        headers={'x-forwarded-proto': 'https'},
        url=SimpleNamespace(scheme='http'),
    )
    assert _get_request_scheme(request, ['10.0.0.0/8']) == 'https'

    request = SimpleNamespace(client=SimpleNamespace(host='10.0.0.2'), headers={}, url=SimpleNamespace(scheme='https'))
    assert _get_request_scheme(request, ['10.0.0.0/8']) == 'https'


@pytest.mark.parametrize('host', ['', 'a' * 256, 'http://example.com', 'example.com/path', 'user@example.com'])
def test_is_safe_host_rejects_unsafe_values(host):
    assert _is_safe_host(host) is False


def test_is_safe_host_accepts_host_with_port():
    assert _is_safe_host('example.com:8443') is True


def test_is_trusted_host_handles_empty_and_case_insensitive_lists():
    assert _is_trusted_host('anything', []) is True
    assert _is_trusted_host('App.Example.com', ['app.example.com']) is True
    assert _is_trusted_host('evil.example.com', ['app.example.com']) is False


def test_parse_basic_auth_accepts_valid_credentials():
    encoded = base64.b64encode(b' alice :secret').decode()
    assert parse_basic_auth(f'Basic {encoded}') == ('alice', 'secret')


def test_parse_basic_auth_rejects_non_basic_scheme():
    assert parse_basic_auth('Bearer token') is None


def test_parse_basic_auth_rejects_empty_username_or_password():
    assert parse_basic_auth('Basic ' + base64.b64encode(b':secret').decode()) is None
    assert parse_basic_auth('Basic ' + base64.b64encode(b'alice:').decode()) is None


def test_parse_basic_auth_rejects_invalid_base64_and_utf8():
    assert parse_basic_auth('Basic !!!!') is None
    assert parse_basic_auth('Basic ' + base64.b64encode(b'\xff:secret').decode()) is None


def test_username_for_log_masks_and_strips_newlines():
    assert BasicAuthRateLimiter()._username_for_log('alice').startswith('a***')
    assert BasicAuthRateLimiter()._username_for_log('').startswith('?***')
    assert BasicAuthRateLimiter(mask_usernames_in_logs=False)._username_for_log('al\nice\r') == 'alice'


def test_username_log_masks_and_strips_newlines():
    assert _username_log('alice').startswith('a***')
    assert _username_log('').startswith('?***')
    assert _username_log('al\nice\r', mask=False) == 'alice'


def test_rate_limiter_prunes_expired_state(monkeypatch):
    clock = _patch_clock(monkeypatch)
    limiter = BasicAuthRateLimiter(max_failures=1, window_seconds=10, lockout_seconds=5)

    limiter.record_failure('10.0.0.1', 'Alice')
    limiter.record_failure('10.0.0.2', 'Bob')
    clock.value = 1100.0

    assert limiter.is_locked_out('10.0.0.1', 'alice') is False
    assert limiter._failures == {}
    assert limiter._lockouts == {}
    assert limiter._user_failures == {}
    assert limiter._user_lockouts == {}


def test_is_locked_out_reports_active_ip_and_user_lockouts(monkeypatch):
    _patch_clock(monkeypatch)
    limiter = BasicAuthRateLimiter(max_failures=1, window_seconds=300, lockout_seconds=60)

    limiter.record_failure('10.0.0.1', 'Alice')

    assert limiter.is_locked_out('10.0.0.1') is True
    assert limiter.is_locked_out('10.0.0.2', 'alice') is True


def test_is_locked_out_clears_expired_lockouts(monkeypatch):
    clock = _patch_clock(monkeypatch)
    limiter = BasicAuthRateLimiter(window_seconds=300, lockout_seconds=60)
    limiter._last_prune = clock.value
    limiter._lockouts['10.0.0.1'] = clock.value - 1
    limiter._failures['10.0.0.1'] = [clock.value - 10]
    limiter._user_lockouts['alice'] = clock.value - 1
    limiter._user_failures['alice'] = [clock.value - 10]

    assert limiter.is_locked_out('10.0.0.1', 'alice') is False
    assert '10.0.0.1' not in limiter._lockouts
    assert 'alice' not in limiter._user_lockouts


def test_is_locked_out_prunes_expired_ip_failures(monkeypatch):
    clock = _patch_clock(monkeypatch)
    limiter = BasicAuthRateLimiter(window_seconds=300)
    limiter._last_prune = clock.value
    limiter._failures['10.0.0.1'] = [clock.value - 301]

    assert limiter.is_locked_out('10.0.0.1') is False
    assert '10.0.0.1' not in limiter._failures


def test_prune_user_removes_only_expired_users():
    limiter = BasicAuthRateLimiter(window_seconds=300)
    limiter._user_failures['alice'] = [100.0]
    limiter._user_failures['bob'] = [999.0]

    limiter._prune_user('alice', 1000.0)
    limiter._prune_user('bob', 1000.0)
    limiter._prune_user('missing', 1000.0)

    assert 'alice' not in limiter._user_failures
    assert 'bob' in limiter._user_failures


def test_record_failure_without_username_tracks_ip_only(monkeypatch):
    _patch_clock(monkeypatch)
    limiter = BasicAuthRateLimiter(max_failures=2, window_seconds=300)

    limiter.record_failure('10.0.0.1')

    assert limiter._failures == {'10.0.0.1': [1000.0]}
    assert limiter._user_failures == {}
    assert limiter.is_locked_out('10.0.0.1') is False


def test_record_failure_tracks_username_below_threshold(monkeypatch):
    _patch_clock(monkeypatch)
    limiter = BasicAuthRateLimiter(max_failures=2, window_seconds=300)

    limiter.record_failure('10.0.0.1', 'Alice')

    assert limiter._user_failures == {'alice': [1000.0]}
    assert limiter._user_lockouts == {}


def test_record_success_clears_ip_and_user_state(monkeypatch):
    _patch_clock(monkeypatch)
    limiter = BasicAuthRateLimiter(max_failures=1, window_seconds=300)

    limiter.record_failure('10.0.0.1')
    limiter.record_success('10.0.0.1')
    limiter.record_failure('10.0.0.2', 'bob')
    limiter.record_success('10.0.0.2', 'bob')

    assert limiter._failures == {}
    assert limiter._lockouts == {}
    assert limiter._user_failures == {}
    assert limiter._user_lockouts == {}


def test_enforce_capacity_evicts_oldest_entries():
    limiter = BasicAuthRateLimiter(window_seconds=300)
    limiter._MAX_TRACKED = 1
    limiter._failures = defaultdict(list, {'old': [10.0], 'new': [20.0], 'empty': []})
    limiter._user_failures = defaultdict(list, {'user': [30.0]})
    limiter._lockouts['old'] = 2000.0
    limiter._user_lockouts['user'] = 2000.0

    limiter._enforce_capacity(10.0)

    assert len(limiter._failures) + len(limiter._user_failures) <= 1


def test_enforce_capacity_stops_when_pruning_frees_space():
    limiter = BasicAuthRateLimiter(window_seconds=300)
    limiter._MAX_TRACKED = 1
    limiter._failures = defaultdict(list, {'old': [1.0]})
    limiter._user_failures = defaultdict(list, {'user': [2.0]})

    limiter._enforce_capacity(1000.0)

    assert limiter._failures == {}
    assert limiter._user_failures == {}


@pytest.mark.parametrize('content', [b'', b'{not json', b'\xff', b'[]'])
def test_shared_state_ignores_empty_or_malformed_files(tmp_path, content):
    limiter = BasicAuthRateLimiter(state_path=_write_state(tmp_path, content))

    assert limiter.is_locked_out('10.0.0.1', 'alice') is False


def test_shared_state_ignores_wrong_container_types(tmp_path):
    payload = {'failures': 'x', 'lockouts': [], 'user_failures': 1, 'user_lockouts': None}
    limiter = BasicAuthRateLimiter(state_path=_write_state(tmp_path, json.dumps(payload).encode()))

    assert limiter.is_locked_out('10.0.0.1', 'alice') is False


def test_shared_state_filters_non_numeric_entries(tmp_path):
    payload = {
        'failures': {'bad': 'x', 'mixed': [1.0, 'x', None]},
        'lockouts': {'bad': 'x'},
        'user_failures': {'bad': 'x'},
        'user_lockouts': {'bad': 'x'},
    }
    limiter = BasicAuthRateLimiter(state_path=_write_state(tmp_path, json.dumps(payload).encode()))

    assert limiter.is_locked_out('10.0.0.1') is False


def test_shared_state_restores_active_lockouts(tmp_path):
    now = time.time()
    payload = {
        'failures': {'10.0.0.1': [now - 1]},
        'lockouts': {'10.0.0.1': now + 60},
        'user_failures': {'alice': [now - 1]},
        'user_lockouts': {'alice': now + 60},
    }
    limiter = BasicAuthRateLimiter(state_path=_write_state(tmp_path, json.dumps(payload).encode()))

    assert limiter.is_locked_out('10.0.0.1') is True
    assert limiter.is_locked_out('10.0.0.2', 'alice') is True


def test_shared_state_falls_back_when_directory_cannot_be_created(tmp_path):
    blocker = tmp_path / 'blocker'
    blocker.write_text('x')
    limiter = BasicAuthRateLimiter(max_failures=1, state_path=str(blocker / 'state.json'))

    limiter.record_failure('10.0.0.1')

    assert limiter.is_locked_out('10.0.0.1') is True


def test_shared_state_falls_back_on_insecure_permissions(tmp_path, caplog):
    path = tmp_path / 'state.json'
    path.write_text('{}')
    path.chmod(0o644)
    limiter = BasicAuthRateLimiter(max_failures=1, state_path=str(path))

    limiter.record_failure('10.0.0.1')

    assert limiter.is_locked_out('10.0.0.1') is True
    assert 'insecure permissions' in caplog.text


def test_success_cache_round_trip_normalizes_username():
    cache = BasicAuthSuccessCache(ttl_seconds=60)

    cache.record_success(' Alice ', 'secret')
    cache.record_success('alice', 'secret')

    assert cache.is_valid('alice', 'secret') is True
    assert cache.is_valid('alice', 'wrong') is False
    cache.clear('alice', 'secret')
    assert cache.is_valid('alice', 'secret') is False


def test_success_cache_disabled_when_ttl_is_zero():
    cache = BasicAuthSuccessCache(ttl_seconds=0)

    cache.record_success('alice', 'secret')

    assert cache.is_valid('alice', 'secret') is False


def test_success_cache_prunes_expired_entries():
    cache = BasicAuthSuccessCache(ttl_seconds=60)
    cache._entries[('alice', 'hash')] = time.time() - 1
    cache._entries[('bob', 'hash')] = time.time() + 60
    cache._last_prune = 0.0

    assert cache.is_valid('alice', 'other') is False
    assert list(cache._entries) == [('bob', 'hash')]
    assert cache.is_valid('alice', 'other') is False
