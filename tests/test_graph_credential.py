"""Tests for the Entra ID credential wrapper that survives kiota closing it."""
import pytest

import sync as sync_module
from sync import AzureADGroupMembers, NonClosingCredential


class FakeCredential:
    """Stand-in for ClientSecretCredential."""

    def __init__(self):
        self.closed = False
        self.token_calls = []

    async def get_token(self, *scopes, **kwargs):
        self.token_calls.append((scopes, kwargs))
        return 'token'

    async def get_token_info(self, *scopes, **kwargs):
        self.token_calls.append((scopes, kwargs))
        return 'token-info'

    async def close(self):
        self.closed = True


@pytest.fixture(autouse=True)
def _isolate_clients():
    sync_module.reset_clients()
    yield
    sync_module.reset_clients()


class TestNonClosingCredential:
    """kiota closes the credential after every token acquisition - it must not stick."""

    @pytest.mark.asyncio
    async def test_close_does_not_close_wrapped_credential(self):
        inner = FakeCredential()

        await NonClosingCredential(inner).close()

        assert inner.closed is False

    @pytest.mark.asyncio
    async def test_close_credential_really_closes(self):
        inner = FakeCredential()

        await NonClosingCredential(inner).close_credential()

        assert inner.closed is True

    @pytest.mark.asyncio
    async def test_get_token_is_delegated(self):
        inner = FakeCredential()
        wrapper = NonClosingCredential(inner)

        assert await wrapper.get_token('scope', enable_cae=True) == 'token'
        assert await wrapper.get_token_info('scope') == 'token-info'
        assert inner.token_calls == [(('scope',), {'enable_cae': True}), (('scope',), {})]


class TestAzureADGroupMembersAuthenticate:
    """The Graph client must be handed a credential kiota cannot close."""

    @pytest.mark.asyncio
    async def test_credential_is_wrapped(self):
        aad = AzureADGroupMembers('tenant', 'client', 'secret')

        await aad.authenticate()

        assert isinstance(aad.credential, NonClosingCredential)
        assert aad.client is not None

    @pytest.mark.asyncio
    async def test_close_drops_client_and_closes_credential(self):
        aad = AzureADGroupMembers('tenant', 'client', 'secret')
        await aad.authenticate()
        inner = FakeCredential()
        aad.credential = NonClosingCredential(inner)

        await aad.close()

        assert inner.closed is True
        assert aad.client is None
        assert aad.credential is None

    @pytest.mark.asyncio
    async def test_close_without_authenticate_is_noop(self):
        await AzureADGroupMembers('tenant', 'client', 'secret').close()

    @pytest.mark.asyncio
    async def test_close_aad_client_closes_shared_client(self, monkeypatch):
        monkeypatch.setenv('AZURE_TENANT_ID', 'tenant')
        monkeypatch.setenv('AZURE_CLIENT_ID', 'client')
        monkeypatch.setenv('AZURE_CLIENT_SECRET', 'secret')
        aad = sync_module.get_aad_client()
        await aad.authenticate()
        inner = FakeCredential()
        aad.credential = NonClosingCredential(inner)

        await sync_module.close_aad_client()

        assert inner.closed is True
