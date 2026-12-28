"""Read-only observations for application views; no signing or reconciliation."""
from concurrent.futures import ThreadPoolExecutor

from web3 import Web3
from keccak_identity import canonical_keccak


def observe_network(*, rpc_urls, chain_id, contract_address, enabled, runtime_keccak=None):
    urls = tuple(dict.fromkeys(rpc_urls))
    status = {
        "connected": False, "chain_id": None, "expected_chain_id": chain_id,
        "latest_block": None, "peer_count": None, "validator_count": None,
        "contract_address": contract_address, "contract_deployed": False,
        "mode": "besu-qbft", "health": "unknown", "rpc_node_count": len(urls),
        "healthy_node_count": 0, "code_node_count": 0,
        "quorum_required": len(urls) * 2 // 3 + 1 if urls else 0,
        "nodes": [],
    }
    if not enabled or not urls:
        status.update(mode="disabled", health="disabled")
        return status

    def probe(index_url):
        index, url = index_url
        node = {"node": index + 1, "reachable": False, "chain_id": None,
                "latest_block": None, "healthy": False, "contract_deployed": False}
        try:
            client = Web3(Web3.HTTPProvider(url, request_kwargs={"timeout": 2}))
            node["chain_id"] = int(client.eth.chain_id)
            node["reachable"] = True
            node["latest_block"] = int(client.eth.block_number)
            node["healthy"] = node["chain_id"] == chain_id
            if contract_address and Web3.is_address(contract_address):
                code = client.eth.get_code(Web3.to_checksum_address(contract_address))
                node["contract_deployed"] = bool(code)
                node["runtime_keccak"] = canonical_keccak(Web3.keccak(code)) if code else None
                if runtime_keccak and node["runtime_keccak"] != canonical_keccak(runtime_keccak):
                    node["contract_deployed"] = False
            # Optional diagnostics never determine RPC availability.
            try:
                validators = client.provider.make_request("qbft_getValidatorsByBlockNumber", ["latest"])
                if isinstance(validators.get("result"), list):
                    node["validator_count"] = len(validators["result"])
                node["peer_count"] = int(client.net.peer_count)
            except Exception:
                pass
        except Exception:
            node["error"] = "RPC_READ_FAILED"
        return node

    with ThreadPoolExecutor(max_workers=min(4, len(urls))) as pool:
        nodes = list(pool.map(probe, enumerate(urls)))
    healthy = [node for node in nodes if node["healthy"]]
    codes = [node for node in healthy if node["contract_deployed"]]
    code_counts = {}
    for node in codes:
        code_counts[node["runtime_keccak"]] = code_counts.get(node["runtime_keccak"], 0) + 1
    code_quorum = max(code_counts.values(), default=0)
    status.update(nodes=nodes, healthy_node_count=len(healthy), code_node_count=code_quorum)
    status["connected"] = len(healthy) >= status["quorum_required"]
    status["contract_deployed"] = code_quorum >= status["quorum_required"]
    if healthy:
        representative = healthy[0]
        status.update(chain_id=chain_id, latest_block=max(node["latest_block"] for node in healthy),
                      validator_count=representative.get("validator_count"),
                      peer_count=representative.get("peer_count"))
    if len(healthy) == len(urls) and code_quorum == len(urls):
        status["health"] = "healthy"
    elif healthy:
        status["health"] = "degraded"
    elif any(node["reachable"] for node in nodes):
        status["health"] = "misconfigured"
    else:
        status["health"] = "offline"
    return status
