"""CarbonChain 性能基准测试 & 安全性验证
生成实验中所需全部量化数据
使用方法: python benchmark.py
"""
import sys, os, json, time, hashlib, secrets, statistics
sys.path.insert(0, os.path.dirname(__file__))

from crypto_module import key_manager, hash_chain, carbon_zkp
from carbon_calculator import calculator
from ecdsa import SigningKey, SECP256k1

# ── 工具函数 ──
def bench(func, iterations=1000, warmup=100, name=""):
    """运行基准测试，返回 (均值_ms, 标准差_ms, 全部结果)"""
    for _ in range(warmup):
        func()
    times = []
    for _ in range(iterations):
        t0 = time.perf_counter()
        func()
        times.append((time.perf_counter() - t0) * 1000)
    avg = statistics.mean(times)
    std = statistics.stdev(times) if len(times) > 1 else 0
    return avg, std, times

def print_result(name, avg_ms, std_ms, unit="ms"):
    print(f"  {name:<40} {avg_ms:>8.4f} ± {std_ms:>8.4f} {unit}")


# ═══════════════════════════════════════════════════════════════
# 实验一：密码学原语性能基准
# ═══════════════════════════════════════════════════════════════
def experiment_1_crypto():
    print("\n" + "=" * 70)
    print("实验一：密码学原语性能基准测试")
    print("=" * 70)

    # 1.1 ECDSA 密钥生成
    print("\n--- 1.1 ECDSA secp256k1 性能 ---")
    a, s, _ = bench(lambda: SigningKey.generate(curve=SECP256k1), 1000, 50, "KeyGen")
    print_result("密钥对生成 (1000次均值)", a, s)

    # ECDSA 签名 - 预先准备数据
    sk = SigningKey.generate(curve=SECP256k1)
    vk = sk.verifying_key
    data_small = b'{"battery_id":"BAT_001","carbon":62.5,"type":"NCM523"}'
    data_large = json.dumps({"battery_id": "BAT_001", "data": [i for i in range(1000)]}).encode()

    # 签名
    def sign_small(): sk.sign(data_small)
    a, s, _ = bench(sign_small, 1000, 50, "Sign-100B")
    print_result("签名 (100B数据, 1000次均值)", a, s)

    def sign_large(): sk.sign(data_large)
    a, s, _ = bench(sign_large, 1000, 50, "Sign-10KB")
    print_result("签名 (10KB数据, 1000次均值)", a, s)

    # 验证
    sig = sk.sign(data_small)
    def verify(): vk.verify(sig, data_small)
    a, s, _ = bench(verify, 1000, 50, "Verify-100B")
    print_result("签名验证 (1000次均值)", a, s)

    # 1.2 SHA-256 哈希链
    print("\n--- 1.2 SHA-256 哈希链性能 ---")

    # 单次哈希
    def hash_once(): hashlib.sha256(b"carbon_footprint_test_data_benchmark").hexdigest()
    a, s, _ = bench(hash_once, 100000, 100, "Hash-Once")
    print_result(f"单次SHA-256 ({100000}次均值)", a, s)

    # 链构建 - 不同长度
    for chain_len in [5, 10, 20, 50, 100]:
        carbon_data = {"co2_kg": 85.4, "source": "矿山A"}
        def build_chain():
            chain = [hash_chain.create_genesis_block("BAT_TEST", carbon_data, "ENT_001")]
            sk_pem, vk_pem = key_manager.generate_keypair()
            for i in range(chain_len - 1):
                chain.append(hash_chain.create_block(
                    "BAT_TEST", f"STAGE_{i+1}", i+1, carbon_data,
                    "ENT_001", chain[-1], sk_pem))
            return chain
        a, s, _ = bench(build_chain, 500, 20, f"Chain-{chain_len}")
        print_result(f"构建{chain_len}区块哈希链 (500次均值)", a, s)

    # 链验证
    sk_pem, vk_pem = key_manager.generate_keypair()
    chain_100 = [hash_chain.create_genesis_block("BAT_V", {"c": 0}, "E1")]
    for i in range(99):
        chain_100.append(hash_chain.create_block("BAT_V", f"S{i}", i+1, {"c": i}, "E1", chain_100[-1], sk_pem))
    def verify_100(): hash_chain.verify_chain(chain_100)
    a, s, _ = bench(verify_100, 500, 20, "Verify-100")
    print_result("验证100区块哈希链 (500次均值)", a, s)

    # 1.3 ZKP 零知识证明
    print("\n--- 1.3 ZKP (Pedersen承诺 + Sigma协议) 性能 ---")

    zkp = carbon_zkp

    # Pedersen承诺
    def do_commit(): zkp.pedersen_commit(6250)
    a, s, _ = bench(do_commit, 1000, 50, "Commit")
    print_result("Pedersen承诺生成 (1000次均值)", a, s)

    # 证明生成 - 不同碳排放值
    binding = secrets.randbits(256)
    for carbon, threshold in [(25.0, 85.0), (50.0, 85.0), (75.0, 85.0)]:
        def gen_proof():  return zkp.generate_proof(carbon, threshold, binding)
        a, s, _ = bench(gen_proof, 1000, 50, f"ZKP-{int(carbon)}vs{int(threshold)}")
        print_result(f"ZKP证明生成 (carbon={carbon}, threshold={threshold}, 1000次均值)", a, s)

    # 验证
    proof = zkp.generate_proof(62.5, 85.0)
    def verify_proof(): zkp.verify_proof(proof)
    a, s, _ = bench(verify_proof, 1000, 50, "ZKP-Verify")
    print_result("ZKP证明验证 (1000次均值)", a, s)


# ═══════════════════════════════════════════════════════════════
# 实验二：碳核算对比
# ═══════════════════════════════════════════════════════════════
def experiment_2_carbon_accounting():
    print("\n" + "=" * 70)
    print("实验二：碳核算模型验证与对比")
    print("=" * 70)

    # 2.1 四种电池类型对比
    print("\n--- 2.1 不同电池类型的碳核算结果 (默认50kWh) ---")
    spec_template = {
        "capacity_kwh": 50,
        "materials": {},
        "manufacturing": {},
        "pack": {},
        "transport": {},
        "usage": {"lifetime_cycles": 1000, "efficiency": 0.92},
        "recycling": {}
    }

    type_materials = {
        "NCM811": {"nickel_sulfate": 38.0, "cobalt_sulfate": 4.5, "manganese_sulfate": 4.5, "lithium_carbonate": 7.2},
        "NCM622": {"nickel_sulfate": 28.0, "cobalt_sulfate": 9.0, "manganese_sulfate": 9.0, "lithium_carbonate": 7.2},
        "NCM523": {"nickel_sulfate": 23.0, "cobalt_sulfate": 11.0, "manganese_sulfate": 11.0, "lithium_carbonate": 7.2},
        "LFP":    {"iron_phosphate": 45.0, "lithium_carbonate": 8.0},
    }

    print(f"  {'类型':<10} {'C1原料':>10} {'C2前驱体':>10} {'C3电芯':>10} {'C4Pack':>10} {'C5运输':>10} {'CTG':>10} {'CTGR':>10} {'碳强度':>10} {'等级':<8}")
    print("  " + "-" * 116)
    for btype, mats in type_materials.items():
        spec = json.loads(json.dumps(spec_template))
        spec["materials"] = mats
        r = calculator.calculate(spec)
        print(f"  {btype:<10} {r['C1_raw_material']:>10.1f} {r['C2_material_prep']:>10.1f} {r['C3_cell_manufacturing']:>10.1f} {r['C4_pack_assembly']:>10.1f} {r['C5_distribution']:>10.1f} {r['C_cradle_to_gate']:>10.1f} {r['C_cradle_to_grave']:>10.1f} {r['carbon_per_kWh']:>10.2f} {r['green_grade']:<8}")

    # 2.2 不同电网因子对比
    print("\n--- 2.2 不同电网因子的C6使用阶段排放对比 (NCM523, 50kWh, 1000循环) ---")
    spec = json.loads(json.dumps(spec_template))
    spec["materials"] = type_materials["NCM523"]
    r_base = calculator.calculate(spec)
    c6_cn = r_base["C6_use_phase"]

    grid_values = {"中国(0.581)": 0.581, "欧盟(0.276)": 0.276, "美国(0.386)": 0.386}
    print(f"  C6使用阶段排放: 中国电网 {c6_cn:.1f} kgCO2eq")
    for label, grid in grid_values.items():
        c6 = (50 * (1/0.92) * 1000) * grid / 0.92
        print(f"    {label:<16} C6 = {c6:.1f} kgCO2eq  (vs.中国差值: {c6 - c6_cn:.1f})")

    # 2.3 不同容量CTGR对比
    print("\n--- 2.3 不同电池容量的CTGR对比 (NCM523) ---")
    print(f"  {'容量(kWh)':<12} {'CTG':>10} {'CTGR':>12} {'碳强度':>10} {'C6占比':>10}")
    print("  " + "-" * 60)
    for cap in [30, 50, 80, 100]:
        spec = json.loads(json.dumps(spec_template))
        spec["capacity_kwh"] = cap
        spec["materials"] = {k: v * (cap/50) for k, v in type_materials["NCM523"].items()}
        r = calculator.calculate(spec)
        pct = r["C6_use_phase"] / r["C_cradle_to_grave"] * 100
        print(f"  {cap:<12} {r['C_cradle_to_gate']:>10.1f} {r['C_cradle_to_grave']:>12.1f} {r['carbon_per_kWh']:>10.2f} {pct:>9.1f}%")


# ═══════════════════════════════════════════════════════════════
# 实验三：安全性验证
# ═══════════════════════════════════════════════════════════════
def experiment_3_security():
    print("\n" + "=" * 70)
    print("实验三：安全性验证实验")
    print("=" * 70)

    # 3.1 哈希链完整性
    print("\n--- 3.1 哈希链防篡改验证 ---")
    sk_pem, vk_pem = key_manager.generate_keypair()
    chain = [hash_chain.create_genesis_block("BAT_SEC", {"co2": 100.0}, "ENT_A")]
    for i in range(5):
        chain.append(hash_chain.create_block("BAT_SEC", f"STAGE_{i}", i+1,
                                              {"co2": 100 + i*10}, "ENT_A", chain[-1], sk_pem))
    ok, msg, _ = hash_chain.verify_chain(chain)
    print(f"  正常链验证: {'通过' if ok else '失败'} — {msg}")

    # 篡改中间区块
    tampered = json.loads(json.dumps(chain))
    tampered[2]["carbon_data"]["co2"] = 9999
    tampered[2]["block_hash"] = hash_chain.hash_block(
        tampered[2]["battery_id"], tampered[2]["stage"],
        tampered[2]["carbon_data"], tampered[2]["timestamp"],
        tampered[2]["prev_block_hash"]
    )
    ok, msg, _ = hash_chain.verify_chain(tampered)
    print(f"  篡改链验证: {'失败(正确检测)' if not ok else '未检测到(错误)'} — {msg}")

    # 3.2 ECDSA防篡改
    print("\n--- 3.2 ECDSA签名防篡改验证 ---")
    from ecdsa import SigningKey, VerifyingKey, SECP256k1, BadSignatureError
    sk = SigningKey.generate(curve=SECP256k1)
    vk = sk.verifying_key
    msg = json.dumps({"battery_id": "BAT_001", "carbon": 62.5}, sort_keys=True).encode()
    sig = sk.sign(msg)

    valid = vk.verify(sig, msg)
    print(f"  原始数据验证: {'通过' if valid else '失败'}")

    msg_t = json.dumps({"battery_id": "BAT_001", "carbon": 9999}, sort_keys=True).encode()
    try:
        vk.verify(sig, msg_t)
        print(f"  篡改数据验证: 未检测到(错误)")
    except BadSignatureError:
        print(f"  篡改数据验证: 正确拒绝 — BadSignatureError")

    # 3.3 ZKP正确性
    print("\n--- 3.3 ZKP零知识证明正确性验证 ---")
    zkp = carbon_zkp

    for carbon, threshold, expect in [(45.0, 85.0, True), (62.5, 85.0, True),
                                       (84.9, 85.0, True), (85.0, 85.0, True),
                                       (85.1, 85.0, False), (120.0, 85.0, False)]:
        # 精确等于阈值的情况
        if carbon == threshold:
            carbon_int = int(carbon * 100)
            threshold_int = int(threshold * 100)
            # 等值需特殊处理：生成零差值证明
            proof = zkp.generate_proof(carbon, threshold)
        else:
            proof = zkp.generate_proof(carbon, threshold)
        if proof:
            ok, msg = zkp.verify_proof(proof)
            print(f"  carbon={carbon}, threshold={threshold}: "
                  f"证明{'生成成功' if proof else '生成失败'} | "
                  f"验证{'通过' if ok else '失败'} | 期望={'合规' if expect else '拒绝'}")
        else:
            print(f"  carbon={carbon}, threshold={threshold}: "
                  f"证明生成失败(超标) | 期望=拒绝 | {'正确' if not expect else '❌异常'}")

    # 3.4 零知识性验证
    print("\n--- 3.4 零知识性验证 (承诺不可逆性) ---")
    carbon_vals = [45.0, 62.5, 84.9]
    for cv in carbon_vals:
        C, _ = zkp.pedersen_commit(int(cv * 100))
        print(f"  carbon={cv} → Pedersen承诺 C = {hex(C)[:40]}...  (无法反推原始值)")


# ═══════════════════════════════════════════════════════════════
# 实验四：系统API响应时间
# ═══════════════════════════════════════════════════════════════
def experiment_4_api_performance():
    print("\n" + "=" * 70)
    print("实验四：系统核心操作端到端响应时间 (本地SQLite)")
    print("=" * 70)

    from database import SessionLocal
    from models import Battery, CarbonBlock, EmissionFactor, CertificateRequest
    from crypto_module import key_manager, hash_chain, carbon_zkp

    db = SessionLocal()

    # 4.1 仪表盘数据查询
    def dashboard_query():
        enterprises = db.query(Battery).count()
        cert_count = db.query(CertificateRequest).filter(
            CertificateRequest.status == "approved").count()
        batteries = db.query(Battery).limit(50).all()
        total_kg = sum(b.total_carbon_kg or 0 for b in batteries)

    a, s, _ = bench(dashboard_query, 500, 20, "Dashboard")
    print_result("仪表盘数据聚合查询 (500次均值)", a, s)

    # 4.2 ZKP端到端 (生成+验证)
    def zkp_full():
        proof = carbon_zkp.generate_proof(62.5, 85.0)
        if proof:
            carbon_zkp.verify_proof(proof)
    a, s, _ = bench(zkp_full, 500, 20, "ZKP-Full")
    print_result("ZKP生成+验证全流程 (500次均值)", a, s)

    # 4.3 哈希链端到端 (6阶段全生命周期)
    sk_pem, vk_pem = key_manager.generate_keypair()
    def chain_full():
        chain = [hash_chain.create_genesis_block("BAT_BMK", {"c": 0}, "E1")]
        for i in range(5):
            chain.append(hash_chain.create_block("BAT_BMK", f"S{i}", i+1,
                                                  {"c": i*20}, "E1", chain[-1], sk_pem))
        hash_chain.verify_chain(chain)
    a, s, _ = bench(chain_full, 500, 20, "Chain-Full")
    print_result("6阶段哈希链构建+验证 (500次均值)", a, s)

    # 4.4 碳核算引擎
    spec = {"capacity_kwh": 50, "materials": {"nickel_sulfate": 23, "cobalt_sulfate": 11,
            "manganese_sulfate": 11, "lithium_carbonate": 7.2}, "manufacturing": {},
            "pack": {}, "transport": {}, "usage": {"lifetime_cycles": 1000, "efficiency": 0.92}, "recycling": {}}
    def calc(): calculator.calculate(spec)
    a, s, _ = bench(calc, 5000, 100, "Calculate")
    print_result("7阶段碳核算 (5000次均值)", a, s)

    db.close()


# ═══════════════════════════════════════════════════════════════
# 主函数
# ═══════════════════════════════════════════════════════════════
if __name__ == "__main__":
    print("CarbonChain v1.0 性能基准测试 & 实验数据生成")
    print("=" * 70)
    print(f"测试环境: Python {sys.version.split()[0]}")
    print(f"密码学库: ecdsa (secp256k1), hashlib (SHA-256)")
    print(f"ZKP方案: Pedersen承诺 + Sigma协议 (Curve25519素数域)")

    experiment_1_crypto()
    experiment_2_carbon_accounting()
    experiment_3_security()
    experiment_4_api_performance()

    print("\n" + "=" * 70)
    print("全部实验完成。")
    print("=" * 70)
