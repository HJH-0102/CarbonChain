from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

import main
import presentation


def test_configured_v4_health_read_ignores_legacy_write_enable_flag(monkeypatch):
    monkeypatch.setattr(main, "CHAIN_ENABLED", False)
    monkeypatch.setattr(main, "CHAIN_V4_RELAYER_RPC_URLS", ("http://node",))
    monkeypatch.setattr(main, "CHAIN_V4_TARGET_CONTRACT_ADDRESS", "0x" + "12" * 20)
    monkeypatch.setattr(main, "observe_network", lambda **options: options)
    assert main._chain_runtime_status()["enabled"] is True


@pytest.mark.parametrize("unreachable,expected,healthy", [(0, "healthy", 4), (1, "degraded", 3), (4, "offline", 0)])
def test_network_quorum_and_optional_metrics(monkeypatch, unreachable, expected, healthy):
    original = presentation.Web3

    def client(url, **kwargs):
        if int(url.rsplit("/", 1)[1]) < unreachable:
            raise OSError("unavailable")
        return SimpleNamespace(
            eth=SimpleNamespace(chain_id=20261012, block_number=100, get_code=lambda address: b"code"),
            provider=SimpleNamespace(make_request=lambda *args: {"error": "optional method disabled"}),
            net=SimpleNamespace(peer_count=3),
        )

    fake = SimpleNamespace(HTTPProvider=lambda url, **kwargs: url, is_address=original.is_address,
                           to_checksum_address=original.to_checksum_address, keccak=original.keccak)
    class Factory:
        HTTPProvider = staticmethod(fake.HTTPProvider)
        is_address = staticmethod(fake.is_address)
        to_checksum_address = staticmethod(fake.to_checksum_address)
        keccak = staticmethod(fake.keccak)
        def __new__(cls, url):
            return client(url)
    monkeypatch.setattr(presentation, "Web3", Factory)
    result = presentation.observe_network(rpc_urls=[f"http://node/{i}" for i in range(4)],
        chain_id=20261012, contract_address="0x" + "12" * 20, enabled=True)
    assert result["health"] == expected
    assert result["healthy_node_count"] == healthy
    assert result["quorum_required"] == 3
    assert result["connected"] == (healthy >= 3)


def test_trust_views_respect_ownership_and_do_not_invent_evidence():
    with TestClient(main.app) as client:
        assert client.get("/api/chain/network").status_code == 401
        assert client.post("/api/auth/login", json={"username": "mfg01", "password": "test-enterprise-123456"}).status_code == 200
        own = "BATTERY" + f"{1:013d}"
        response = client.get(f"/api/trust/{own}")
        assert response.status_code == 200
        assert response.json()["data"]["trust"]["onchain"] is False
        assert response.json()["data"]["trust"]["evidence"] == []
        assert client.get("/api/regulator/blockchain/operations").status_code == 403
        assert client.post("/api/auth/login", json={"username": "mfg02", "password": "test-enterprise-123456"}).status_code == 200
        assert client.get(f"/api/trust/{own}").status_code == 403
