"""Tests for GitHub App token caching, reuse and network resilience."""
import time

import pytest
import requests

import sync as sync_module
from sync import GitHubAppTokenManager, GitHubOrgManager


class FakeResponse:
    def __init__(self, status_code=201, json_data=None, headers=None, text=''):
        self.status_code = status_code
        self._json = json_data if json_data is not None else {}
        self.headers = headers or {}
        self.text = text

    def json(self):
        return self._json


def token_response(token='ghs_abc', expires_in=3600):
    expires_at = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(time.time() + expires_in))
    return FakeResponse(201, {'token': token, 'expires_at': expires_at})


@pytest.fixture
def tm():
    return GitHubAppTokenManager('123', '456', 'key')


@pytest.fixture(autouse=True)
def _no_sleep(monkeypatch):
    """Keep backoff from actually sleeping in tests."""
    monkeypatch.setattr(sync_module.time, 'sleep', lambda s: None)


@pytest.fixture(autouse=True)
def _fake_jwt(monkeypatch):
    monkeypatch.setattr(sync_module.jwt, 'encode', lambda *a, **kw: 'fake.jwt')


class TestTokenReuse:
    """A cached token must be reused instead of refetched every call."""

    def test_token_fetched_once_and_reused(self, tm, monkeypatch):
        calls = []
        monkeypatch.setattr(requests, 'post', lambda *a, **kw: (calls.append(1), token_response())[1])

        first = tm.get_token()
        for _ in range(200):
            tm.get_token()

        assert first == 'ghs_abc'
        assert len(calls) == 1, 'token should be fetched once, not per call'

    def test_refreshes_inside_margin(self, tm, monkeypatch):
        calls = []

        def post(*a, **kw):
            calls.append(1)
            return token_response(token=f'ghs_{len(calls)}')
        monkeypatch.setattr(requests, 'post', post)

        assert tm.get_token() == 'ghs_1'
        # Pretend we are inside the 5-minute refresh margin
        tm.token_expires_at = int(time.time()) + tm.TOKEN_REFRESH_MARGIN - 1
        assert tm.get_token() == 'ghs_2'
        assert len(calls) == 2

    def test_sends_a_timeout(self, tm, monkeypatch):
        seen = {}
        monkeypatch.setattr(requests, 'post',
                            lambda *a, **kw: (seen.update(kw), token_response())[1])
        tm.get_token()
        assert seen.get('timeout') == tm.REQUEST_TIMEOUT, 'must not use connect timeout=None'


class TestTokenFetchResilience:
    """Network failures during a refresh must not break the caller."""

    def test_retries_connect_timeout_then_succeeds(self, tm, monkeypatch):
        calls = []

        def post(*a, **kw):
            calls.append(1)
            if len(calls) < 3:
                raise requests.exceptions.ConnectTimeout('timed out')
            return token_response()
        monkeypatch.setattr(requests, 'post', post)

        assert tm.get_token() == 'ghs_abc'
        assert len(calls) == 3

    def test_raises_after_exhausting_retries(self, tm, monkeypatch):
        def post(*a, **kw):
            raise requests.exceptions.ConnectTimeout('timed out')
        monkeypatch.setattr(requests, 'post', post)

        with pytest.raises(Exception, match='Error getting GitHub App token'):
            tm.get_token()

    def test_does_not_retry_bad_credentials(self, tm, monkeypatch):
        calls = []
        monkeypatch.setattr(requests, 'post', lambda *a, **kw: (
            calls.append(1), FakeResponse(401, text='Bad credentials'))[1])

        with pytest.raises(Exception, match='401'):
            tm.get_token()
        assert len(calls) == 1, '4xx is not transient - should fail fast'

    def test_retries_server_error(self, tm, monkeypatch):
        calls = []

        def post(*a, **kw):
            calls.append(1)
            return FakeResponse(500, text='boom') if len(calls) < 2 else token_response()
        monkeypatch.setattr(requests, 'post', post)

        assert tm.get_token() == 'ghs_abc'
        assert len(calls) == 2

    def test_reuses_still_valid_token_when_refresh_fails(self, tm, monkeypatch):
        """The exact reported failure: refresh blip must not fail the cycle."""
        monkeypatch.setattr(requests, 'post', lambda *a, **kw: token_response())
        assert tm.get_token() == 'ghs_abc'

        # Enter the refresh margin - token still valid for 4 more minutes
        tm.token_expires_at = int(time.time()) + 240

        def post(*a, **kw):
            raise requests.exceptions.ConnectTimeout('Connection to api.github.com timed out')
        monkeypatch.setattr(requests, 'post', post)

        assert tm.get_token() == 'ghs_abc', 'should fall back to the still-valid token'

    def test_raises_when_token_actually_expired(self, tm, monkeypatch):
        monkeypatch.setattr(requests, 'post', lambda *a, **kw: token_response())
        tm.get_token()

        tm.token_expires_at = int(time.time()) - 1  # genuinely expired

        def post(*a, **kw):
            raise requests.exceptions.ConnectTimeout('timed out')
        monkeypatch.setattr(requests, 'post', post)

        with pytest.raises(Exception):
            tm.get_token()


class TestRequestWithRetry:
    """GitHubOrgManager must survive network errors, not just HTTP errors."""

    @pytest.fixture
    def gh(self, monkeypatch):
        monkeypatch.setattr(requests, 'post', lambda *a, **kw: token_response())
        return GitHubOrgManager(GitHubAppTokenManager('1', '2', 'k'), 'testorg')

    def test_retries_network_error_then_succeeds(self, gh, monkeypatch):
        calls = []

        def get(url, **kw):
            calls.append(1)
            if len(calls) < 3:
                raise requests.exceptions.ConnectionError('Max retries exceeded')
            return FakeResponse(200, [{'slug': 'copilot'}])
        monkeypatch.setattr(requests, 'get', get)

        r = gh._request_with_retry('get', 'https://api.github.com/orgs/testorg/teams')

        assert r.status_code == 200
        assert len(calls) == 3

    def test_raises_original_error_when_all_attempts_fail(self, gh, monkeypatch):
        def get(url, **kw):
            raise requests.exceptions.ConnectionError('Max retries exceeded')
        monkeypatch.setattr(requests, 'get', get)

        # Must raise, not return None (which would blow up as AttributeError later)
        with pytest.raises(requests.exceptions.ConnectionError):
            gh._request_with_retry('get', 'https://api.github.com/orgs/testorg/teams')

    def test_sends_a_timeout(self, gh, monkeypatch):
        seen = {}
        monkeypatch.setattr(requests, 'get',
                            lambda url, **kw: (seen.update(kw), FakeResponse(200, []))[1])
        gh._request_with_retry('get', 'https://api.github.com/orgs/testorg/teams')
        assert seen.get('timeout') == gh.REQUEST_TIMEOUT

    def test_caller_can_override_timeout(self, gh, monkeypatch):
        seen = {}
        monkeypatch.setattr(requests, 'get',
                            lambda url, **kw: (seen.update(kw), FakeResponse(200, []))[1])
        gh._request_with_retry('get', 'https://api.github.com/x', timeout=5)
        assert seen.get('timeout') == 5


class TestSharedClients:
    """Clients must be process-wide singletons so tokens survive across cycles."""

    @pytest.fixture(autouse=True)
    def _reset(self):
        sync_module.reset_clients()
        yield
        sync_module.reset_clients()

    def test_token_manager_is_reused(self):
        assert sync_module.get_token_manager() is sync_module.get_token_manager()

    def test_github_manager_is_reused_and_shares_token_manager(self):
        gh = sync_module.get_github_manager()
        assert gh is sync_module.get_github_manager()
        assert gh.token_manager is sync_module.get_token_manager()

    def test_aad_client_is_reused(self):
        assert sync_module.get_aad_client() is sync_module.get_aad_client()

    def test_reset_creates_fresh_instances(self):
        before = sync_module.get_token_manager()
        sync_module.reset_clients()
        assert sync_module.get_token_manager() is not before
