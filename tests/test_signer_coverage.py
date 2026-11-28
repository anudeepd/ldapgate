"""Branch coverage for TimedSigner malformed and edge-case tokens."""

import base64
import hashlib
import hmac
import json
import time

import pytest

from ldapgate._signer import BadSignature, TimedSigner

_TEST_SECRET = 'x9Q#mK2vL$pN4wR8tJ6bY3cH7fG1eA5!'


def _sign(raw: bytes) -> str:
    encoded = base64.urlsafe_b64encode(raw).rstrip(b'=').decode()
    signature = hmac.new((':' + _TEST_SECRET).encode(), encoded.encode(), hashlib.sha256).hexdigest()
    return f'{encoded}.{signature}'


def test_token_over_max_length_is_rejected():
    with pytest.raises(BadSignature):
        TimedSigner(_TEST_SECRET).loads('a' * 4097)


def test_non_string_token_is_rejected():
    with pytest.raises(BadSignature):
        TimedSigner(_TEST_SECRET).loads(None)


def test_signed_payload_that_is_not_a_mapping_is_rejected():
    token = _sign(json.dumps(['not', 'a', 'mapping']).encode())
    with pytest.raises(BadSignature):
        TimedSigner(_TEST_SECRET).loads(token)


def test_signed_payload_without_data_key_is_rejected():
    token = _sign(json.dumps({'t': 0}).encode())
    with pytest.raises(BadSignature):
        TimedSigner(_TEST_SECRET).loads(token)


def test_signed_payload_that_is_not_json_is_rejected():
    token = _sign(b'not-json')
    with pytest.raises(BadSignature):
        TimedSigner(_TEST_SECRET).loads(token)


def test_payload_whose_base64_needs_no_padding_round_trips():
    signer = TimedSigner(_TEST_SECRET)
    for size in range(1, 40):
        payload = {'d': 'x' * size, 't': 0.0}
        token = _sign(json.dumps(payload, separators=(',', ':')).encode())
        if len(token.split('.', 1)[0]) % 4 == 0:
            assert signer.loads(token) == 'x' * size
            return
    pytest.fail('no payload size produced base64 with length divisible by four')


def test_timestamp_missing_from_payload_is_treated_as_expired():
    token = _sign(json.dumps({'d': 'value'}, separators=(',', ':')).encode())
    with pytest.raises(BadSignature):
        TimedSigner(_TEST_SECRET).loads(token, max_age=0)


def test_future_timestamp_is_clamped_to_zero_age():
    token = _sign(json.dumps({'d': 'value', 't': time.time() + 3600}, separators=(',', ':')).encode())
    assert TimedSigner(_TEST_SECRET).loads(token, max_age=1) == 'value'
