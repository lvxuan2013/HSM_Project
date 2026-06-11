"""测试用 fixture：客户端与 API Key。"""
import pytest
from httpx import ASGITransport, AsyncClient

from hsm_server.main import app


@pytest.fixture
def api_key_tenant1():
    return "demo-api-key-tenant1"


@pytest.fixture
def api_key_tenant2():
    return "demo-api-key-tenant2"


@pytest.fixture
def api_key_auditor():
    return "demo-api-key-auditor1"


@pytest.fixture
async def client():
    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://test",
    ) as ac:
        yield ac
