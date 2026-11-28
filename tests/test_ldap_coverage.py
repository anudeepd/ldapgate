"""Behavioral coverage for LDAP authentication and connection pooling."""

import asyncio
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from ldap3.core.exceptions import LDAPException

from ldapgate.config import LDAPSettings
from ldapgate.ldap import _POOL_KEEPALIVE_INTERVAL, LDAPAuthenticator, _LDAPConnectionPool


def _settings(**kwargs) -> LDAPSettings:
    values = {
        'url': 'ldaps://dc.example.com:636',
        'bind_dn': 'CN=svc,CN=Users,DC=example,DC=com',
        'bind_password': 'secret',
        'base_dn': 'DC=example,DC=com',
        'allowed_users': ['alice'],
        'timeout': 1,
    }
    values.update(kwargs)
    return LDAPSettings(**values)


class _Entry:
    """Minimal ldap3 entry with the membership mapping used by ldap.py."""

    def __init__(self, entry_dn: str, attributes=None):
        self.entry_dn = entry_dn
        self.attributes = attributes or {}

    def __contains__(self, attribute: str) -> bool:
        return attribute in self.attributes

    def __getitem__(self, attribute: str):
        return SimpleNamespace(values=self.attributes[attribute])


class _BrokenEntry:
    def __contains__(self, _attribute: str) -> bool:
        raise RuntimeError('broken entry')


class _FakeConnection:
    def __init__(
        self,
        *,
        entries=None,
        referrals=None,
        result=None,
        search_entries=None,
        search_errors=None,
        open_error=None,
        bind_error=None,
        starttls_error=None,
        unbind_error=None,
    ):
        self.entries = list(entries or [])
        self.result = dict(result) if result is not None else {'referrals': list(referrals or [])}
        self.search_entries = list(search_entries or [])
        self.search_errors = list(search_errors or [])
        self.open_error = open_error
        self.bind_error = bind_error
        self.starttls_error = starttls_error
        self.unbind_error = unbind_error
        self.bound = False
        self.open_calls = 0
        self.bind_calls = 0
        self.starttls_calls = 0
        self.unbind_calls = 0
        self.search_calls = []
        self.constructor_args = ()
        self.constructor_kwargs = {}

    def open(self):
        self.open_calls += 1
        if self.open_error is not None:
            raise self.open_error
        return True

    def start_tls(self):
        self.starttls_calls += 1
        if self.starttls_error is not None:
            raise self.starttls_error
        return True

    def bind(self):
        self.bind_calls += 1
        if self.bind_error is not None:
            raise self.bind_error
        self.bound = True
        return True

    def unbind(self):
        self.unbind_calls += 1
        if self.unbind_error is not None:
            raise self.unbind_error
        self.bound = False
        return True

    def search(self, **kwargs):
        self.search_calls.append(kwargs)
        if self.search_errors:
            error = self.search_errors.pop(0)
            if error is not None:
                raise error
        if self.search_entries:
            self.entries = list(self.search_entries.pop(0))
        return True


class _ConnectionFactory:
    def __init__(self, *specs):
        self.specs = list(specs)
        self.created = []

    def __call__(self, *args, **kwargs):
        spec = self.specs.pop(0) if self.specs else {}
        connection = _FakeConnection(**spec)
        connection.constructor_args = args
        connection.constructor_kwargs = kwargs
        self.created.append(connection)
        return connection


@pytest.fixture(autouse=True)
def _no_auth_delay(monkeypatch):
    monkeypatch.setattr(LDAPAuthenticator, '_MIN_AUTH_TIME', 0)


def test_authenticator_rejects_insecure_tls_without_override():
    with pytest.raises(ValueError, match='TLS certificate validation is set to NONE'):
        LDAPAuthenticator(_settings(tls_validate='NONE'))


def test_authenticator_allows_insecure_tls_with_explicit_override():
    auth = LDAPAuthenticator(_settings(tls_validate='NONE', block_tls_verify_none=False))
    auth.close()


def test_authenticator_rejects_plaintext_ldap_without_override():
    with pytest.raises(ValueError, match='Plaintext LDAP'):
        LDAPAuthenticator(_settings(url='ldap://dc.example.com:389'))


def test_authenticator_allows_plaintext_ldap_with_explicit_override():
    auth = LDAPAuthenticator(_settings(url='ldap://dc.example.com:389', block_plaintext_ldap=False))
    auth.close()


def test_authenticator_allows_plaintext_ldap_with_starttls():
    auth = LDAPAuthenticator(_settings(url='ldap://dc.example.com:389', use_starttls=True))
    auth.close()


def test_authenticator_rejects_unrestricted_referrals_without_override():
    with pytest.raises(ValueError, match='follow_referrals is enabled but referral_allowed_hosts is empty'):
        LDAPAuthenticator(_settings(follow_referrals=True))


def test_authenticator_allows_unrestricted_referrals_with_explicit_override():
    auth = LDAPAuthenticator(_settings(follow_referrals=True, block_unrestricted_referrals=False))
    auth.close()


def test_authenticator_allows_restricted_referrals():
    auth = LDAPAuthenticator(_settings(follow_referrals=True, referral_allowed_hosts=['dc2.example.com']))
    auth.close()


@pytest.mark.asyncio
async def test_authenticate_returns_false_on_timeout(monkeypatch):
    auth = LDAPAuthenticator(_settings())

    async def stalled_worker(*_args):
        await asyncio.Event().wait()

    monkeypatch.setattr('ldapgate.ldap.asyncio.to_thread', stalled_worker)

    assert await auth.authenticate('alice', 'password') is False


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ('username', 'password'),
    [
        ('', 'password'),
        ('alice', ''),
        ('a' * 257, 'password'),
        ('alice', 'p' * 1025),
    ],
)
async def test_authenticate_rejects_invalid_input(username, password):
    auth = LDAPAuthenticator(_settings())
    assert await auth.authenticate(username, password) is False


@pytest.mark.asyncio
async def test_authenticate_rejects_user_outside_allowlist():
    factory = _ConnectionFactory()
    with patch('ldapgate.ldap.Connection', factory):
        auth = LDAPAuthenticator(_settings(allowed_users=['Alice']))
        assert await auth.authenticate('bob', 'password') is False

    assert factory.created == []


@pytest.mark.asyncio
async def test_authenticate_binds_user_and_escapes_filter_value():
    username = 'a\\*()\x00\n\u00e9'
    user_dn = 'CN=Alice,DC=example,DC=com'
    factory = _ConnectionFactory(
        {'entries': [_Entry(user_dn)]},
        {},
    )
    with patch('ldapgate.ldap.Connection', factory):
        auth = LDAPAuthenticator(
            _settings(
                allowed_users=None,
                require_authorization_rule=False,
                user_filter='(uid={username})',
            )
        )
        assert await auth.authenticate(username, 'password') is True
        auth.close()

    service_conn, user_conn = factory.created
    assert service_conn.search_calls[0]['search_filter'] == r'(uid=a\5c\2a\28\29\00\0a\c3\a9)'
    assert service_conn.search_calls[0]['search_base'] == 'DC=example,DC=com'
    assert user_conn.constructor_kwargs['user'] == user_dn
    assert user_conn.constructor_kwargs['password'] == 'password'
    assert user_conn.bound is False


@pytest.mark.asyncio
async def test_authenticate_accepts_allowlist_case_insensitively():
    factory = _ConnectionFactory({'entries': [_Entry('CN=Alice,DC=example,DC=com')]}, {})
    with patch('ldapgate.ldap.Connection', factory):
        auth = LDAPAuthenticator(_settings(allowed_users=['Alice']))
        assert await auth.authenticate('alice', 'password') is True
        auth.close()


@pytest.mark.asyncio
async def test_authenticate_rejects_missing_user():
    factory = _ConnectionFactory({'entries': []})
    with patch('ldapgate.ldap.Connection', factory):
        auth = LDAPAuthenticator(_settings())
        assert await auth.authenticate('alice', 'password') is False
        auth.close()

    assert len(factory.created) == 1


@pytest.mark.asyncio
async def test_authenticate_rejects_ambiguous_user():
    factory = _ConnectionFactory(
        {'entries': [_Entry('CN=Alice,DC=example,DC=com'), _Entry('CN=Other,DC=example,DC=com')]}
    )
    with patch('ldapgate.ldap.Connection', factory):
        auth = LDAPAuthenticator(_settings())
        assert await auth.authenticate('alice', 'password') is False
        auth.close()


@pytest.mark.asyncio
async def test_authenticate_returns_false_on_ldap_search_error():
    factory = _ConnectionFactory({'search_errors': [LDAPException('search failed')]})
    with patch('ldapgate.ldap.Connection', factory):
        auth = LDAPAuthenticator(_settings())
        assert await auth.authenticate('alice', 'password') is False
        auth.close()

    assert factory.created[0].bound is False


@pytest.mark.asyncio
async def test_authenticate_returns_false_on_unexpected_search_error():
    factory = _ConnectionFactory({'search_errors': [RuntimeError('search failed')]})
    with patch('ldapgate.ldap.Connection', factory):
        auth = LDAPAuthenticator(_settings())
        assert await auth.authenticate('alice', 'password') is False
        assert factory.created[0].bound is True
        auth.close()


@pytest.mark.asyncio
async def test_authenticate_returns_false_when_user_bind_fails():
    factory = _ConnectionFactory(
        {'entries': [_Entry('CN=Alice,DC=example,DC=com')]},
        {'bind_error': LDAPException('bind failed')},
    )
    with patch('ldapgate.ldap.Connection', factory):
        auth = LDAPAuthenticator(_settings())
        assert await auth.authenticate('alice', 'password') is False
        auth.close()


@pytest.mark.asyncio
async def test_authenticate_follows_allowed_user_referral():
    user_dn = 'CN=Alice,DC=referral,DC=example,DC=com'
    factory = _ConnectionFactory(
        {
            'entries': [],
            'referrals': ['ldaps://dc2.example.com/DC=referral,DC=example,DC=com'],
        },
        {'entries': [_Entry(user_dn)], 'result': {'description': 'success'}},
        {},
    )
    config = _settings(
        follow_referrals=True,
        referral_allowed_hosts=['dc2.example.com'],
    )
    with patch('ldapgate.ldap.Connection', factory):
        auth = LDAPAuthenticator(config)
        assert await auth.authenticate('alice', 'password') is True
        auth.close()

    service_conn, referral_conn, user_conn = factory.created
    assert service_conn.entries[0].entry_dn == user_dn
    assert referral_conn.search_calls[0]['search_base'] == 'DC=referral,DC=example,DC=com'
    assert user_conn.constructor_kwargs['user'] == user_dn


@pytest.mark.asyncio
async def test_authenticate_checks_group_after_successful_bind():
    user_dn = 'CN=Alice,DC=example,DC=com'
    group = _Entry('CN=app-users,DC=example,DC=com', {'member': [user_dn]})
    factory = _ConnectionFactory(
        {'search_entries': [[_Entry(user_dn)], [group]]},
        {},
    )
    with patch('ldapgate.ldap.Connection', factory):
        auth = LDAPAuthenticator(_settings(group_dn='CN=app-users,DC=example,DC=com'))
        assert await auth.authenticate('alice', 'password') is True
        auth.close()

    assert factory.created[0].search_calls[1]['search_base'] == 'CN=app-users,DC=example,DC=com'


@pytest.mark.asyncio
async def test_authenticate_rejects_authenticated_user_outside_group():
    user_dn = 'CN=Alice,DC=example,DC=com'
    group = _Entry('CN=app-users,DC=example,DC=com', {'member': ['CN=Bob,DC=example,DC=com']})
    factory = _ConnectionFactory(
        {'search_entries': [[_Entry(user_dn)], [group]]},
        {},
    )
    with patch('ldapgate.ldap.Connection', factory):
        auth = LDAPAuthenticator(_settings(group_dn='CN=app-users,DC=example,DC=com'))
        assert await auth.authenticate('alice', 'password') is False
        auth.close()


@pytest.mark.asyncio
async def test_authenticate_checks_group_after_failed_login():
    factory = _ConnectionFactory({'entries': [], 'search_entries': [[], []]})
    with patch('ldapgate.ldap.Connection', factory):
        auth = LDAPAuthenticator(_settings(group_dn='CN=app-users,DC=example,DC=com'))
        assert await auth.authenticate('alice', 'password') is False
        auth.close()

    assert len(factory.created) == 1
    assert factory.created[0].search_calls[1]['search_filter'] == '(objectClass=groupOfNames)'


def test_group_membership_accepts_unique_member():
    user_dn = 'CN=Alice,DC=example,DC=com'
    group = _Entry('CN=app-users,DC=example,DC=com', {'uniqueMember': [user_dn]})
    factory = _ConnectionFactory({'entries': [group]})
    with patch('ldapgate.ldap.Connection', factory):
        auth = LDAPAuthenticator(_settings(group_dn='CN=app-users,DC=example,DC=com'))
        assert auth._check_group_membership(user_dn) is True
        auth.close()


def test_group_membership_falls_back_to_broad_group_search():
    user_dn = 'CN=Alice,DC=example,DC=com'
    group = _Entry('CN=app-users,DC=example,DC=com', {'member': [user_dn]})
    factory = _ConnectionFactory({'entries': [], 'search_entries': [[], [group]]})
    with patch('ldapgate.ldap.Connection', factory):
        auth = LDAPAuthenticator(_settings(group_dn='CN=app-users,DC=example,DC=com'))
        assert auth._check_group_membership(user_dn) is True
        auth.close()

    search_calls = factory.created[0].search_calls
    assert [call['search_filter'] for call in search_calls] == [
        '(objectClass=groupOfNames)',
        '(objectClass=*)',
    ]


def test_group_membership_returns_false_when_group_is_missing():
    factory = _ConnectionFactory({'entries': [], 'search_entries': [[], []]})
    with patch('ldapgate.ldap.Connection', factory):
        auth = LDAPAuthenticator(_settings(group_dn='CN=app-users,DC=example,DC=com'))
        assert auth._check_group_membership('CN=Alice,DC=example,DC=com') is False
        auth.close()


def test_group_membership_returns_false_on_ldap_error():
    factory = _ConnectionFactory({'search_errors': [LDAPException('search failed')]})
    with patch('ldapgate.ldap.Connection', factory):
        auth = LDAPAuthenticator(_settings(group_dn='CN=app-users,DC=example,DC=com'))
        assert auth._check_group_membership('CN=Alice,DC=example,DC=com') is False
        auth.close()


def test_group_membership_returns_false_on_unexpected_entry_error():
    factory = _ConnectionFactory({'entries': [_BrokenEntry()]})
    with patch('ldapgate.ldap.Connection', factory):
        auth = LDAPAuthenticator(_settings(group_dn='CN=app-users,DC=example,DC=com'))
        assert auth._check_group_membership('CN=Alice,DC=example,DC=com') is False
        auth.close()


def test_group_membership_follows_allowed_referral():
    user_dn = 'CN=Alice,DC=example,DC=com'
    group = _Entry('CN=app-users,DC=example,DC=com', {'member': [user_dn]})
    factory = _ConnectionFactory(
        {
            'entries': [],
            'referrals': ['ldaps://dc2.example.com/CN=app-users,DC=example,DC=com'],
        },
        {'entries': [group], 'result': {'description': 'success'}},
    )
    config = _settings(
        group_dn='CN=app-users,DC=example,DC=com',
        follow_referrals=True,
        referral_allowed_hosts=['dc2.example.com'],
    )
    with patch('ldapgate.ldap.Connection', factory):
        auth = LDAPAuthenticator(config)
        assert auth._check_group_membership(user_dn) is True
        auth.close()

    assert factory.created[1].search_calls[0]['attributes'] == ['member', 'uniqueMember', 'memberOf']


def test_follow_referrals_returns_without_referrals():
    factory = _ConnectionFactory()
    with patch('ldapgate.ldap.Connection', factory):
        auth = LDAPAuthenticator(_settings())
        conn = _FakeConnection(referrals=[])
        auth._follow_search_referrals(conn, 'DC=example,DC=com', '(uid=alice)', 'SUBTREE')
        auth.close()

    assert factory.created == []


def test_follow_referrals_skips_malformed_and_disallowed_referrals():
    factory = _ConnectionFactory()
    config = _settings(
        follow_referrals=True,
        referral_allowed_hosts=['dc2.example.com'],
    )
    with patch('ldapgate.ldap.Connection', factory):
        auth = LDAPAuthenticator(config)
        conn = _FakeConnection(
            referrals=[
                'not-a-url',
                'ldaps://evil.example.com/DC=example,DC=com',
            ]
        )
        auth._follow_search_referrals(conn, 'DC=example,DC=com', '(uid=alice)', 'SUBTREE')
        auth.close()

    assert factory.created == []


def test_follow_referrals_replaces_entries_with_first_success():
    user_dn = 'CN=Alice,DC=referral,DC=example,DC=com'
    referral_entry = _Entry(user_dn)
    factory = _ConnectionFactory({'entries': [referral_entry], 'result': {'description': 'success'}})
    config = _settings(
        follow_referrals=True,
        referral_allowed_hosts=['dc2.example.com'],
    )
    with patch('ldapgate.ldap.Connection', factory):
        auth = LDAPAuthenticator(config)
        conn = _FakeConnection(referrals=['ldaps://dc2.example.com/DC=referral,DC=example,DC=com'])
        auth._follow_search_referrals(conn, 'DC=example,DC=com', '(uid=alice)', 'SUBTREE')
        auth.close()

    assert conn.entries == [referral_entry]
    assert conn.result == {'description': 'success'}
    assert factory.created[0].constructor_kwargs['user'] == config.bind_dn
    assert factory.created[0].constructor_kwargs['password'] == 'secret'
    assert factory.created[0].constructor_kwargs['auto_referrals'] is False


def test_follow_referrals_follows_any_host_without_allowlist():
    user_dn = 'CN=Alice,DC=referral,DC=example,DC=com'
    factory = _ConnectionFactory({'entries': [_Entry(user_dn)], 'result': {'description': 'success'}})
    config = _settings(
        follow_referrals=True,
        block_unrestricted_referrals=False,
    )
    with patch('ldapgate.ldap.Connection', factory):
        auth = LDAPAuthenticator(config)
        conn = _FakeConnection(referrals=['ldaps://dc2.example.com/DC=referral,DC=example,DC=com'])
        auth._follow_search_referrals(conn, 'DC=example,DC=com', '(uid=alice)', 'SUBTREE')
        auth.close()

    assert len(factory.created) == 1
    assert conn.entries[0].entry_dn == user_dn


def test_follow_referrals_uses_search_base_and_starttls_without_path():
    factory = _ConnectionFactory({'entries': [], 'result': {'description': 'no entries'}})
    config = _settings(
        url='ldap://dc.example.com:389',
        use_starttls=True,
        follow_referrals=True,
        referral_allowed_hosts=['dc2.example.com'],
    )
    with patch('ldapgate.ldap.Connection', factory):
        auth = LDAPAuthenticator(config)
        conn = _FakeConnection(referrals=['ldap://dc2.example.com'])
        auth._follow_search_referrals(conn, 'DC=example,DC=com', '(uid=alice)', 'SUBTREE')
        auth.close()

    referral_conn = factory.created[0]
    assert referral_conn.search_calls[0]['search_base'] == 'DC=example,DC=com'
    assert referral_conn.starttls_calls == 1
    assert conn.entries == []
    assert conn.result == {'description': 'no entries'}


def test_follow_referrals_continues_after_referral_error():
    user_dn = 'CN=Alice,DC=referral,DC=example,DC=com'
    factory = _ConnectionFactory(
        {'open_error': LDAPException('server unavailable')},
        {'entries': [_Entry(user_dn)], 'result': {'description': 'success'}},
    )
    config = _settings(
        follow_referrals=True,
        referral_allowed_hosts=['dc2.example.com'],
    )
    with patch('ldapgate.ldap.Connection', factory):
        auth = LDAPAuthenticator(config)
        conn = _FakeConnection(
            referrals=[
                'ldaps://dc2.example.com/DC=unreachable,DC=example,DC=com',
                'ldaps://dc2.example.com/DC=referral,DC=example,DC=com',
            ]
        )
        auth._follow_search_referrals(conn, 'DC=example,DC=com', '(uid=alice)', 'SUBTREE')
        auth.close()

    assert len(factory.created) == 2
    assert conn.entries[0].entry_dn == user_dn


def test_pool_reuses_bound_connection_and_releases_it():
    factory = _ConnectionFactory({})
    with patch('ldapgate.ldap.Connection', factory):
        pool = _LDAPConnectionPool(_settings())
        with pool.connection() as first:
            assert first.bound is True
        with pool.connection() as second:
            assert second is first
        pool.release()

    assert len(factory.created) == 1
    assert factory.created[0].bound is False


def test_pool_refreshes_connection_after_keepalive_interval():
    factory = _ConnectionFactory({}, {})
    with patch('ldapgate.ldap.Connection', factory):
        pool = _LDAPConnectionPool(_settings())
        with patch(
            'ldapgate.ldap.time.monotonic',
            side_effect=[0.0, _POOL_KEEPALIVE_INTERVAL + 1, _POOL_KEEPALIVE_INTERVAL + 1],
        ):
            with pool.connection() as first:
                pass
            with pool.connection() as second:
                assert second is not first
        pool.release()

    assert len(factory.created) == 2
    assert factory.created[0].unbind_calls == 1


def test_pool_rebinds_idle_unbound_connection():
    factory = _ConnectionFactory({})
    with patch('ldapgate.ldap.Connection', factory):
        pool = _LDAPConnectionPool(_settings())
        with pool.connection() as first:
            pass
        first.bound = False
        with pool.connection() as second:
            assert second is first
        pool.release()

    assert len(factory.created) == 1
    assert factory.created[0].bind_calls == 2


def test_pool_discards_idle_connection_when_rebind_fails():
    factory = _ConnectionFactory({}, {})
    with patch('ldapgate.ldap.Connection', factory):
        pool = _LDAPConnectionPool(_settings())
        with pool.connection() as first:
            pass
        first.bound = False
        first.bind_error = LDAPException('connection expired')
        with pool.connection() as second:
            assert second is not first
        pool.release()

    assert len(factory.created) == 2
    assert factory.created[0].unbind_calls == 1


def test_pool_returns_slot_after_open_failure():
    factory = _ConnectionFactory({'open_error': RuntimeError('cannot open')}, {})
    with patch('ldapgate.ldap.Connection', factory):
        pool = _LDAPConnectionPool(_settings())
        with pytest.raises(RuntimeError), pool.connection():
            pass
        with pool.connection() as conn:
            assert conn.bound is True
        pool.release()

    assert len(factory.created) == 2


def test_pool_times_out_waiting_for_slot():
    pool = _LDAPConnectionPool(_settings())
    pool._semaphore = MagicMock()
    pool._semaphore.acquire.return_value = False

    with pytest.raises(TimeoutError), pool.connection():
        pass


def test_pool_discards_connection_after_ldap_error():
    factory = _ConnectionFactory({}, {})
    with patch('ldapgate.ldap.Connection', factory):
        pool = _LDAPConnectionPool(_settings())
        with pytest.raises(LDAPException), pool.connection():
            raise LDAPException('connection dropped')
        with pool.connection() as conn:
            assert conn is not factory.created[0]
        pool.release()

    assert factory.created[0].unbind_calls == 1


def test_pool_returns_connection_after_unexpected_error():
    factory = _ConnectionFactory({})
    with patch('ldapgate.ldap.Connection', factory):
        pool = _LDAPConnectionPool(_settings())
        with pytest.raises(RuntimeError), pool.connection():
            raise RuntimeError('caller failed')
        with pool.connection() as conn:
            assert conn is factory.created[0]
        pool.release()

    assert len(factory.created) == 1


def test_pool_release_suppresses_unbind_errors():
    factory = _ConnectionFactory({})
    with patch('ldapgate.ldap.Connection', factory):
        pool = _LDAPConnectionPool(_settings())
        with pool.connection():
            pass
        factory.created[0].unbind_error = LDAPException('already closed')
        pool.release()

    assert pool._idle == []


def test_pool_open_connection_uses_starttls_and_auto_referrals():
    factory = _ConnectionFactory({})
    config = _settings(
        url='ldap://dc.example.com:389',
        use_starttls=True,
        follow_referrals=True,
        block_unrestricted_referrals=False,
    )
    with patch('ldapgate.ldap.Connection', factory):
        pool = _LDAPConnectionPool(config)
        pool._open_connection()

    connection = factory.created[0]
    assert connection.starttls_calls == 1
    assert connection.constructor_kwargs['auto_referrals'] is True


def test_connect_uses_starttls_for_user_bind():
    factory = _ConnectionFactory({})
    config = _settings(url='ldap://dc.example.com:389', use_starttls=True)
    with patch('ldapgate.ldap.Connection', factory):
        auth = LDAPAuthenticator(config)
        auth._connect('CN=Alice,DC=example,DC=com', 'password')
        auth.close()

    assert factory.created[0].starttls_calls == 1


def test_close_suppresses_pool_release_error():
    auth = LDAPAuthenticator(_settings())
    auth._pool = MagicMock()
    auth._pool.release.side_effect = RuntimeError('release failed')

    auth.close()


def test_no_tls_for_plain_ldap_without_starttls():
    auth = LDAPAuthenticator(_settings(url='ldap://dc.example.com:389', block_plaintext_ldap=False))
    assert auth.tls is None
    auth.close()
