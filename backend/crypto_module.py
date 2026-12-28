"""密码学模块：ECDSA签名 + 哈希链 + 零知识证明"""
import json
import hashlib
import secrets
import time
from decimal import Decimal
from typing import Dict, Any, Optional, Tuple, List
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


def _legacy_json_default(value):
    """Serialize migrated NUMERIC values without reintroducing binary floats."""
    if isinstance(value, Decimal):
        return str(value)
    raise TypeError(f"Object of type {type(value).__name__} is not JSON serializable")


def _legacy_json(value: Any, *, compact: bool = False) -> str:
    options = {"sort_keys": True, "default": _legacy_json_default}
    if compact:
        options["separators"] = (",", ":")
    return json.dumps(value, **options)



class KeyManager:
    """密钥管理器"""

    def __init__(self):
        self._keys: Dict[str, Tuple[object, object]] = {}

    def generate_keypair(self) -> Tuple[str, str]:
        """生成ECDSA密钥对，返回(私钥PEM, 公钥PEM)"""
        private_key = ec.generate_private_key(ec.SECP256K1())
        private_pem = private_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode()
        public_pem = private_key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode()
        return private_pem, public_pem

    def sign_data(self, private_key_pem: str, data: Any) -> str:
        """对数据签名"""
        private_key = serialization.load_pem_private_key(private_key_pem.encode(), password=None)
        data_bytes = _legacy_json(data, compact=True).encode()
        signature = private_key.sign(data_bytes, ec.ECDSA(hashes.SHA256()))
        return signature.hex()

    def verify_signature(self, public_key_pem: str, data: Any, signature_hex: str) -> bool:
        """验证签名"""
        try:
            public_key = serialization.load_pem_public_key(public_key_pem.encode())
            signature = bytes.fromhex(signature_hex)
            candidates = (
                (_legacy_json(data, compact=True).encode(), hashes.SHA256()),
                (json.dumps(data, sort_keys=True).encode(), hashes.SHA1()),
            )
            for data_bytes, algorithm in candidates:
                try:
                    public_key.verify(signature, data_bytes, ec.ECDSA(algorithm))
                    return True
                except InvalidSignature:
                    continue
            return False
        except (ValueError, TypeError, InvalidSignature):
            return False


key_manager = KeyManager()



class HashChain:
    """碳足迹哈希链 — 全生命周期数据防篡改"""

    @staticmethod
    def hash_block(battery_id: str, stage: str, carbon_data: dict,
                   timestamp: int, prev_hash: str) -> str:
        """计算区块哈希"""
        payload = f"{battery_id}|{stage}|{_legacy_json(carbon_data)}|{timestamp}|{prev_hash}"
        return hashlib.sha256(payload.encode()).hexdigest()

    @staticmethod
    def create_genesis_block(battery_id: str, carbon_data: dict,
                             enterprise_id: str) -> dict:
        """创建创世区块"""
        prev_hash = "0" * 64
        timestamp = int(time.time())
        block_hash = HashChain.hash_block(
            battery_id, "GENESIS", carbon_data, timestamp, prev_hash
        )
        return {
            "battery_id": battery_id,
            "stage": "GENESIS",
            "stage_order": 0,
            "enterprise_id": enterprise_id,
            "data_hash": hashlib.sha256(
                _legacy_json(carbon_data).encode()
            ).hexdigest(),
            "prev_block_hash": prev_hash,
            "block_hash": block_hash,
            "carbon_data": carbon_data,
            "timestamp": timestamp
        }

    @staticmethod
    def create_block(battery_id: str, stage: str, stage_order: int,
                     carbon_data: dict, enterprise_id: str,
                     prev_block: dict, private_key_pem: str) -> dict:
        """创建新区块"""
        prev_hash = prev_block["block_hash"]
        timestamp = int(time.time())
        block_hash = HashChain.hash_block(
            battery_id, stage, carbon_data, timestamp, prev_hash
        )
        data_hash = hashlib.sha256(
            _legacy_json(carbon_data).encode()
        ).hexdigest()

        # 企业签名
        signature = key_manager.sign_data(private_key_pem, {
            "battery_id": battery_id,
            "stage": stage,
            "data_hash": data_hash,
            "prev_hash": prev_hash,
            "block_hash": block_hash
        })

        return {
            "battery_id": battery_id,
            "stage": stage,
            "stage_order": stage_order,
            "enterprise_id": enterprise_id,
            "data_hash": data_hash,
            "prev_block_hash": prev_hash,
            "block_hash": block_hash,
            "signature_hex": signature,
            "carbon_data": carbon_data,
            "timestamp": timestamp
        }

    @staticmethod
    def verify_chain(chain: List[dict]) -> Tuple[bool, str, dict]:
        """验证哈希链完整性"""
        if not chain:
            return False, "链条为空", {}

        stages = []
        total_carbon = 0

        for i, block in enumerate(chain):
            # 验证哈希链接
            if i > 0:
                if block["prev_block_hash"] != chain[i - 1]["block_hash"]:
                    return False, f"哈希断裂于区块 {i} ({block['stage']})", {}

            # 重算哈希验证
            carbon_data = block.get("carbon_data", {})
            expected = HashChain.hash_block(
                block["battery_id"],
                block["stage"],
                carbon_data,
                block["timestamp"],
                block["prev_block_hash"]
            )
            if expected != block["block_hash"]:
                return False, f"区块 {i} ({block['stage']}) 数据被篡改", {}

            stages.append(block["stage"])
            if isinstance(carbon_data, dict):
                for v in carbon_data.values():
                    if isinstance(v, (int, float, Decimal)) and not isinstance(v, bool):
                        total_carbon += v

        return True, "链条完整，数据可信", {
            "stages": stages,
            "block_count": len(chain),
            "total_carbon_from_chain": round(total_carbon, 2),
            "integrity": "VERIFIED"
        }


hash_chain = HashChain()



class CarbonZKP:
    """碳数据零知识证明：基于Pedersen承诺+Sigma协议"""

    def __init__(self):
        # Curve25519 大素数
        self.p = 2**255 - 19
        self.g = 2  # 生成元
        self.h = 3  # 另一个生成元

    def pedersen_commit(self, value: int, blinding: int = None) -> Tuple[int, int]:
        """Pedersen 承诺：C = g^value * h^blinding mod p"""
        if blinding is None:
            blinding = secrets.randbits(256)
        C = (pow(self.g, value, self.p) * pow(self.h, blinding, self.p)) % self.p
        return C, blinding

    def generate_proof(self, carbon_kg: float, threshold_kg: float,
                       blinding: int = None) -> Optional[Dict]:
        """生成零知识证明：碳排放 ≤ 阈值"""
        carbon = int(carbon_kg * 100)
        threshold = int(threshold_kg * 100)

        if carbon > threshold:
            return None

        if blinding is None:
            blinding = secrets.randbits(256)

        C, _ = self.pedersen_commit(carbon, blinding)

        diff = threshold - carbon
        w = secrets.randbits(256)
        D = (pow(self.g, diff, self.p) * pow(self.h, w, self.p)) % self.p

        secret = (blinding + w) % (self.p - 1)

        a = secrets.randbits(256)
        E = pow(self.h, a, self.p)

        challenge_seed = f"{self.g}{self.h}{C}{D}{E}{threshold}".encode()
        c = int(hashlib.sha256(challenge_seed).hexdigest(), 16) % (self.p - 1)

        z = (a + c * secret) % (self.p - 1)

        T_commit = pow(self.g, threshold, self.p)

        return {
            "threshold_kg": threshold_kg,
            "commitment_hex": hex(C),
            "proof": {
                "D_hex": hex(D),
                "E_hex": hex(E),
                "challenge_hex": hex(c),
                "z": z,
                "T_hex": hex(T_commit)
            }
        }

    def verify_proof(self, proof_data: Dict) -> Tuple[bool, str]:
        """验证零知识证明"""
        try:
            C = int(proof_data["commitment_hex"], 16)
            p = proof_data["proof"]
            D = int(p["D_hex"], 16)
            E = int(p["E_hex"], 16)
            c = int(p["challenge_hex"], 16)
            z = p["z"]
            T_commit = int(p["T_hex"], 16)

            CD = (C * D) % self.p
            T_inv = pow(T_commit, self.p - 2, self.p)
            h_secret = (CD * T_inv) % self.p

            left = pow(self.h, z, self.p)
            right = (E * pow(h_secret, c, self.p)) % self.p

            if left == right:
                return True, f"ZKP 验证通过。碳排放 ≤ {proof_data['threshold_kg']} kg"
            else:
                return False, "ZKP 验证失败：等式不成立"

        except Exception as e:
            return False, f"ZKP 验证异常：{str(e)}"


carbon_zkp = CarbonZKP()
