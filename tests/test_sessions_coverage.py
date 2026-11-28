"""Branch coverage for session tracking, revocation storage, and CSRF replay guards."""

import json

import pytest

from ldapgate._signer import TimedSigner
from ldapgate.sessions import SessionManager

_TEST_SECRET = 'x9Q#mK2vL$pN4wR8tJ6bY3cH7fG1eA5!'


def _manager(**kwargs) -> SessionManager:
    return SessionManager(_TEST_SECRET, **kwargs)


def test_short_secret_is_rejected():
    with pytest.raises(ValueError, match='too weak'):
        SessionManager('short')


def test_long_secret_with_weak_indicator_is_rejected():
    with pytest.raises(ValueError, match='too weak'):
        SessionManager('x' * 40 + 'secret')


def test_username_over_max_length_is_rejected():
    with pytest.raises(ValueError, match='maximum length'):
        _manager().create_session('a' * (SessionManager.MAX_USERNAME_LENGTH + 1))


def test_session_token_with_non_mapping_payload_is_rejected():
    manager = _manager()
    token = TimedSigner(_TEST_SECRET).dumps(['admin'])
    assert manager.verify_session(token) is None


def test_session_token_without_username_is_rejected():
    manager = _manager()
    assert manager.verify_session(TimedSigner(_TEST_SECRET).dumps({'c': 'bound'})) is None


def test_idle_timeout_tracks_cookie_it_has_not_seen(monkeypatch):
    now = 1000.0
    monkeypatch.setattr('ldapgate.sessions.time.monotonic', lambda: now)
    issuer = _manager(session_ttl=3600)
    verifier = _manager(session_ttl=3600, idle_timeout=60)

    cookie = issuer.create_session('alice')

    assert verifier.verify_session(cookie) == 'alice'


def test_revoke_malformed_cookie_does_not_raise():
    manager = _manager()
    manager.revoke_session('not-a-token')
    assert manager.verify_session('not-a-token') is None


def test_revoke_signed_non_mapping_payload_leaves_username_unset():
    manager = _manager()
    token = TimedSigner(_TEST_SECRET).dumps('not-a-session')

    manager.revoke_session(token)

    assert manager.verify_session(token) is None


def test_revoke_unknown_username_with_limit_is_safe():
    manager = _manager(max_sessions_per_user=1)
    cookie = manager.create_session('alice')

    manager.revoke_session(cookie, username='ghost')

    assert manager.verify_session(cookie) is None


def test_revoke_last_session_clears_user_tracking():
    manager = _manager(max_sessions_per_user=1)
    cookie = manager.create_session('alice')

    manager.revoke_session(cookie)

    assert manager.verify_session(cookie) is None
    assert manager.verify_session(manager.create_session('alice')) == 'alice'


def test_untrack_session_without_username_is_noop():
    # The public revoke path only calls this helper with a username, so the
    # empty-username guard needs a direct call to stay covered.
    manager = _manager(max_sessions_per_user=1)
    cookie = manager.create_session('alice')

    manager._untrack_session(cookie, '')

    assert manager.verify_session(cookie) == 'alice'


def test_pruning_expired_tracking_does_not_revoke_older_cookie(monkeypatch):
    now = 1000.0
    monkeypatch.setattr('ldapgate.sessions.time.monotonic', lambda: now)
    manager = _manager(session_ttl=60, max_sessions_per_user=1)
    old_cookie = manager.create_session('alice')

    now = 1061.0
    manager.create_session('alice')

    assert manager.verify_session(old_cookie) == 'alice'


def test_pruning_expired_activity_drops_it_from_user_revocation(monkeypatch):
    now = 1000.0
    monkeypatch.setattr('ldapgate.sessions.time.monotonic', lambda: now)
    manager = _manager(session_ttl=60)
    manager.create_session('alice')

    now = 1061.0
    manager.create_session('bob')

    assert manager.revoke_user_sessions('alice') == 0


def test_revocation_file_round_trip(tmp_path):
    path = tmp_path / 'state' / 'revoked.json'
    manager = _manager(session_ttl=3600, revocation_path=str(path))
    cookie = manager.create_session('alice')

    manager.revoke_session(cookie)

    assert manager.verify_session(cookie) is None
    assert cookie in json.loads(path.read_text())


def test_user_revocation_marker_round_trips_through_file(tmp_path):
    path = tmp_path / 'revoked.json'
    manager = _manager(session_ttl=3600, revocation_path=str(path))
    old_cookie = manager.create_session('alice')
    manager.revoke_user_sessions('alice')

    assert manager.verify_session(old_cookie) is None
    assert manager.verify_session(manager.create_session('alice')) is None

    manager.restore_user_sessions('alice')

    assert manager.verify_session(manager.create_session('alice')) == 'alice'


def test_revocation_file_rejects_stale_and_non_numeric_entries(tmp_path):
    path = tmp_path / 'revoked.json'
    fresh_expiry = 9999999999.0
    path.write_text(json.dumps({'stale': 1, 'bad': 'value', 'fresh': fresh_expiry}))
    path.chmod(0o600)
    manager = _manager(session_ttl=3600, revocation_path=str(path))

    assert manager.verify_session(manager.create_session('alice')) == 'alice'
    assert json.loads(path.read_text()) == {'fresh': fresh_expiry}


@pytest.mark.parametrize('raw', [b'not json', b'\xff\xfe', b'[]'])
def test_corrupt_revocation_file_is_ignored(tmp_path, raw):
    path = tmp_path / 'revoked.json'
    path.write_bytes(raw)
    path.chmod(0o600)
    manager = _manager(session_ttl=3600, revocation_path=str(path))

    assert manager.verify_session(manager.create_session('alice')) == 'alice'


def test_unopenable_revocation_path_falls_back_to_memory(tmp_path):
    blocker = tmp_path / 'blocker'
    blocker.write_text('not a directory')
    manager = _manager(revocation_path=str(blocker / 'revoked.json'))
    cookie = manager.create_session('alice')

    manager.revoke_session(cookie)

    assert manager.verify_session(cookie) is None


def test_revoke_user_sessions_drops_limited_tracking_entries():
    manager = _manager(session_ttl=3600, max_sessions_per_user=2)
    manager.create_session('Alice')
    manager.create_session('alice')
    manager.create_session('bob')

    assert manager.revoke_user_sessions('ALICE') == 2
    assert manager.revoke_user_sessions('ALICE') == 0


def test_csrf_token_with_non_mapping_payload_is_rejected():
    manager = _manager()
    token = TimedSigner(_TEST_SECRET, salt='ldapgate-csrf').dumps('not-a-mapping')

    assert manager.validate_csrf_token(token) is False


def test_csrf_token_is_single_use():
    manager = _manager()
    token = manager.generate_csrf_token()

    assert manager.validate_csrf_token(token) is True
    assert manager.validate_csrf_token(token) is False


def test_expired_csrf_usage_records_are_pruned(monkeypatch):
    # Token expiry uses the wall clock while usage records use the monotonic
    # clock. Advancing only the monotonic clock lets the record expire while
    # the token stays valid, which makes the prune visible in the record set.
    now = 1000.0
    monkeypatch.setattr('ldapgate.sessions.time.monotonic', lambda: now)
    manager = _manager(csrf_ttl=10)
    first = manager.generate_csrf_token()
    assert manager.validate_csrf_token(first) is True
    first_key = next(iter(manager._csrf_used))

    now = 1011.0
    second = manager.generate_csrf_token()
    assert manager.validate_csrf_token(second) is True
    assert first_key not in manager._csrf_used

    third = manager.generate_csrf_token()
    assert manager.validate_csrf_token(third) is True
