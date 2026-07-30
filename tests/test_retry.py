"""Tests for retry decorator with tenacity."""
import pytest
from retry import async_retry_transient, is_transient_error, retry_on_closed_transport

CLOSED = ("HTTP transport has already been closed. You may check if you're calling a "
          "function outside of the `async with` of your client creation.")


class TestIsTransientError:
    """Tests for transient error detection."""

    def test_connection_reset_is_transient(self):
        assert is_transient_error(ConnectionResetError("reset"))

    def test_connection_terminated_message_is_transient(self):
        """h2 ConnectionTerminated errors should be detected."""
        exc = Exception("ConnectionTerminated error_code:0")
        assert is_transient_error(exc)

    def test_value_error_is_not_transient(self):
        assert not is_transient_error(ValueError("bad input"))


class TestAsyncRetryTransient:
    """Tests for async retry decorator."""

    @pytest.mark.asyncio
    async def test_retries_on_transient_error(self):
        """Should retry and succeed after transient errors."""
        call_count = 0

        @async_retry_transient
        async def fails_twice():
            nonlocal call_count
            call_count += 1
            if call_count < 3:
                raise ConnectionResetError("transient")
            return "success"

        result = await fails_twice()

        assert result == "success"
        assert call_count == 3

    @pytest.mark.asyncio
    async def test_no_retry_on_non_transient(self):
        """Non-transient errors should not be retried."""
        call_count = 0

        @async_retry_transient
        async def raises_value_error():
            nonlocal call_count
            call_count += 1
            raise ValueError("not transient")

        with pytest.raises(ValueError):
            await raises_value_error()

        assert call_count == 1


class FakeGraphClient:
    """Client whose transport is closed until close() rebuilds it."""

    def __init__(self, failures: int):
        self.failures = failures
        self.calls = 0
        self.closes = 0

    async def close(self):
        self.closes += 1

    @retry_on_closed_transport
    async def fetch(self, group: str):
        self.calls += 1
        if self.calls <= self.failures:
            raise ValueError(CLOSED)
        return f'members of {group}'


class TestRetryOnClosedTransport:
    """Tests for recovery from a permanently closed HTTP transport."""

    @pytest.mark.asyncio
    async def test_reauthenticates_and_retries(self):
        client = FakeGraphClient(failures=1)

        assert await client.fetch('PIM_OWNERS_GITHUB') == 'members of PIM_OWNERS_GITHUB'
        assert client.closes == 1
        assert client.calls == 2

    @pytest.mark.asyncio
    async def test_gives_up_after_one_retry(self):
        """A second closed transport is a real problem - do not loop forever."""
        client = FakeGraphClient(failures=2)

        with pytest.raises(ValueError, match='already been closed'):
            await client.fetch('PIM_OWNERS_GITHUB')

        assert client.calls == 2
        assert client.closes == 1

    @pytest.mark.asyncio
    async def test_healthy_call_is_untouched(self):
        client = FakeGraphClient(failures=0)

        assert await client.fetch('PIM_OWNERS_GITHUB') == 'members of PIM_OWNERS_GITHUB'
        assert client.calls == 1
        assert client.closes == 0

    @pytest.mark.asyncio
    async def test_other_value_errors_propagate(self):
        client = FakeGraphClient(failures=0)

        async def boom(self, group):
            raise ValueError('bad group name')

        wrapped = retry_on_closed_transport(boom)
        with pytest.raises(ValueError, match='bad group name'):
            await wrapped(client, 'x')

        assert client.closes == 0
