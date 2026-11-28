"""Coverage tests for the ldapgate command line interface."""

import json
import os
import runpy
import sys

import pytest
from click.testing import CliRunner

from ldapgate import cli as cli_module
from ldapgate.cli import cli, main, serve
from ldapgate.config import LDAPConfig, LDAPSettings, ProxySettings


def _config(backend_url: str | None = None) -> LDAPConfig:
    return LDAPConfig(
        ldap=LDAPSettings(
            url='ldaps://dc.example.com:636',
            bind_dn='cn=admin,dc=example,dc=org',
            bind_password='admin',
            base_dn='dc=example,dc=org',
            allowed_users=['alice'],
        ),
        proxy=ProxySettings(
            backend_url=backend_url,
            secret_key='a4f8c2e1b7d9e3f6a1b4c7d0e3f6a9b2c5d8e1f4a7b0c3d6e9f2a5b8c1d4e7',
        ),
    )


def test_sanitize_error_message_redacts_config_details():
    message = (
        'failed /etc/ldapgate/conf.yaml password=hunter2 secret=s3 bind_dn=cn=admin '
        'ldap://ldap.example.com ldaps://ldap.example.com:636'
    )

    safe = cli_module._sanitize_error_message(ValueError(message))

    assert '[REDACTED_CONFIG_PATH]' in safe
    assert '[REDACTED_PASSWORD]' in safe
    assert '[REDACTED_SECRET]' in safe
    assert '[REDACTED_DN]' in safe
    assert safe.count('[REDACTED_URL]') == 2
    assert 'hunter2' not in safe
    assert 'ldaps://' not in safe


def test_cli_help_lists_serve_command():
    result = CliRunner().invoke(cli, ['--help'])

    assert result.exit_code == 0
    assert 'serve' in result.output


def test_serve_runs_uvicorn_for_plain_http_localhost(monkeypatch):
    config = _config()
    app = object()
    calls = []
    monkeypatch.setattr(cli_module, 'load_config', lambda *_args: config)
    monkeypatch.setattr(cli_module, 'create_proxy_app', lambda _cfg: app)
    monkeypatch.setattr(cli_module.uvicorn, 'run', lambda *args, **kwargs: calls.append((args, kwargs)))

    result = CliRunner().invoke(
        serve,
        ['--backend', 'http://127.0.0.1:8080', '--host', '127.0.0.1', '--port', '9100'],
    )

    assert result.exit_code == 0
    assert 'Backend: http://127.0.0.1:8080' in result.output
    assert calls == [
        (
            (app,),
            {'host': '127.0.0.1', 'port': 9100, 'log_level': 'info', 'log_config': None},
        )
    ]


def test_serve_runs_uvicorn_for_https_backend(monkeypatch):
    config = _config()
    calls = []
    monkeypatch.setattr(cli_module, 'load_config', lambda *_args: config)
    monkeypatch.setattr(cli_module, 'create_proxy_app', lambda _cfg: object())
    monkeypatch.setattr(cli_module.uvicorn, 'run', lambda *args, **kwargs: calls.append((args, kwargs)))

    result = CliRunner().invoke(serve, ['--backend', 'https://backend.example.com'])

    assert result.exit_code == 0
    assert calls[0][1]['host'] == '0.0.0.0'
    assert calls[0][1]['port'] == 9000


def test_serve_rejects_plain_http_for_remote_backend(monkeypatch):
    monkeypatch.setattr(cli_module, 'load_config', lambda *_args: _config())

    result = CliRunner().invoke(serve, ['--backend', 'http://backend.example.com'])

    assert result.exit_code == 1
    assert 'must use https://' in result.stderr


def test_serve_requires_backend_url(monkeypatch):
    monkeypatch.setattr(cli_module, 'load_config', lambda *_args: _config())

    result = CliRunner().invoke(serve, [])

    assert result.exit_code == 1
    assert 'proxy.backend_url is required' in result.stderr


def test_serve_reports_missing_config_without_traceback(monkeypatch):
    def raise_missing(_path):
        raise FileNotFoundError('/etc/ldapgate/conf.yaml')

    monkeypatch.setattr(cli_module, 'load_config', raise_missing)

    result = CliRunner().invoke(serve, ['--config', '/etc/ldapgate/conf.yaml'])

    assert result.exit_code == 1
    assert result.stderr.strip() == 'Error: Config file not found'


def test_serve_sanitizes_config_errors(monkeypatch):
    def raise_config_error(_path):
        raise ValueError('cannot read /etc/ldapgate/conf.yaml password=hunter2')

    monkeypatch.setattr(cli_module, 'load_config', raise_config_error)

    result = CliRunner().invoke(serve, ['--config', '/etc/ldapgate/conf.yaml'])

    assert result.exit_code == 1
    assert '[REDACTED_CONFIG_PATH]' in result.stderr
    assert '[REDACTED_PASSWORD]' in result.stderr
    assert 'hunter2' not in result.stderr


def test_serve_reload_writes_private_config_file(monkeypatch, tmp_path):
    reload_path = tmp_path / 'reload.json'
    fd = os.open(reload_path, os.O_CREAT | os.O_RDWR, 0o600)
    log_path = tmp_path / 'logs' / 'ldapgate.log'
    config_path = tmp_path / 'ldapgate.yaml'
    calls = []
    monkeypatch.setenv(cli_module._RELOAD_FILE_ENV, str(tmp_path / 'placeholder.json'))
    monkeypatch.setattr(cli_module.tempfile, 'mkstemp', lambda **_kwargs: (fd, str(reload_path)))
    monkeypatch.setattr(cli_module, 'load_config', lambda *_args: _config())
    monkeypatch.setattr(cli_module.uvicorn, 'run', lambda *args, **kwargs: calls.append((args, kwargs)))

    result = CliRunner().invoke(
        serve,
        [
            '--config',
            str(config_path),
            '--backend',
            'http://localhost:8080',
            '--host',
            '127.0.0.1',
            '--port',
            '9200',
            '--reload',
            '--log-file',
            str(log_path),
        ],
    )

    assert result.exit_code == 0
    assert clicks_call_uses_factory(calls)
    payload = json.loads(reload_path.read_text())
    assert payload == {
        'config': str(config_path),
        'backend': 'http://localhost:8080',
        'host': '127.0.0.1',
        'port': 9200,
        'log_file': str(log_path),
    }
    assert log_path.exists()


def test_serve_reload_without_overrides_writes_empty_config(monkeypatch, tmp_path):
    reload_path = tmp_path / 'reload.json'
    fd = os.open(reload_path, os.O_CREAT | os.O_RDWR, 0o600)
    monkeypatch.setenv(cli_module._RELOAD_FILE_ENV, str(tmp_path / 'placeholder.json'))
    monkeypatch.setattr(cli_module.tempfile, 'mkstemp', lambda **_kwargs: (fd, str(reload_path)))
    monkeypatch.setattr(cli_module, 'load_config', lambda *_args: _config(backend_url='http://localhost:8080'))
    monkeypatch.setattr(cli_module.uvicorn, 'run', lambda *_args, **_kwargs: None)

    result = CliRunner().invoke(serve, ['--reload'])

    assert result.exit_code == 0
    assert json.loads(reload_path.read_text()) == {}


def clicks_call_uses_factory(calls) -> bool:
    args, kwargs = calls[0]
    return args == ('ldapgate.cli:_reload_app_factory',) and kwargs['factory'] is True and kwargs['reload'] is True


def test_reload_app_factory_applies_temp_file_overrides(monkeypatch, tmp_path):
    reload_path = tmp_path / 'reload.json'
    log_path = tmp_path / 'logs' / 'ldapgate.log'
    config_path = tmp_path / 'ldapgate.yaml'
    reload_path.write_text(
        json.dumps(
            {
                'config': str(config_path),
                'log_file': str(log_path),
                'backend': 'http://localhost:8080',
                'host': '127.0.0.1',
                'port': '9300',
            }
        )
    )
    monkeypatch.setenv(cli_module._RELOAD_FILE_ENV, str(reload_path))
    config = _config()
    sentinel = object()
    seen = {}

    def fake_load(path):
        seen['path'] = path
        return config

    monkeypatch.setattr(cli_module, 'load_config', fake_load)
    monkeypatch.setattr(cli_module, 'create_proxy_app', lambda _cfg: sentinel)

    app = cli_module._reload_app_factory()

    assert app is sentinel
    assert seen['path'] == str(config_path)
    assert config.proxy.backend_url == 'http://localhost:8080'
    assert config.proxy.listen_host == '127.0.0.1'
    assert config.proxy.listen_port == 9300
    assert reload_path.exists() is False
    assert cli_module._RELOAD_FILE_ENV not in os.environ
    assert log_path.exists()


@pytest.mark.parametrize('content', [None, '{not json'])
def test_reload_app_factory_ignores_missing_or_invalid_temp_file(monkeypatch, tmp_path, content):
    reload_path = tmp_path / 'reload.json'
    if content is not None:
        reload_path.write_text(content)
    monkeypatch.setenv(cli_module._RELOAD_FILE_ENV, str(reload_path))
    config = _config(backend_url='https://backend.example.com')
    sentinel = object()
    monkeypatch.setattr(cli_module, 'load_config', lambda _path: config)
    monkeypatch.setattr(cli_module, 'create_proxy_app', lambda _cfg: sentinel)

    assert cli_module._reload_app_factory() is sentinel
    assert reload_path.exists() is False


def test_reload_app_factory_works_without_temp_file(monkeypatch):
    monkeypatch.delenv(cli_module._RELOAD_FILE_ENV, raising=False)
    config = _config(backend_url='http://localhost:8080')
    sentinel = object()
    monkeypatch.setattr(cli_module, 'load_config', lambda _path: config)
    monkeypatch.setattr(cli_module, 'create_proxy_app', lambda _cfg: sentinel)

    assert cli_module._reload_app_factory() is sentinel


def test_reload_app_factory_requires_backend(monkeypatch):
    monkeypatch.delenv(cli_module._RELOAD_FILE_ENV, raising=False)
    monkeypatch.setattr(cli_module, 'load_config', lambda _path: _config())

    with pytest.raises(ValueError, match='backend_url is required'):
        cli_module._reload_app_factory()


def test_reload_app_factory_reports_sanitized_load_error(monkeypatch, capsys):
    def raise_config_error(_path):
        raise ValueError('cannot read /etc/ldapgate/conf.yaml password=hunter2')

    monkeypatch.delenv(cli_module._RELOAD_FILE_ENV, raising=False)
    monkeypatch.setattr(cli_module, 'load_config', raise_config_error)

    with pytest.raises(ValueError, match='cannot read'):
        cli_module._reload_app_factory()

    stderr = capsys.readouterr().err
    assert '[REDACTED_CONFIG_PATH]' in stderr
    assert '[REDACTED_PASSWORD]' in stderr
    assert 'hunter2' not in stderr


def test_main_invokes_cli(monkeypatch):
    called = []
    monkeypatch.setattr(cli_module, 'cli', lambda: called.append(True))

    main()

    assert called == [True]


@pytest.mark.filterwarnings('ignore:.*found in sys.modules.*:RuntimeWarning')
def test_module_entrypoint_runs_main(monkeypatch):
    monkeypatch.setattr(sys, 'argv', ['ldapgate', '--help'])

    with pytest.raises(SystemExit) as exc_info:
        runpy.run_module('ldapgate.cli', run_name='__main__')

    assert exc_info.value.code == 0
