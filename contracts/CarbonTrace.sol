// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.19;

/**
 * CarbonTrace — 动力电池碳足迹链上存证合约
 * 部署到 Ganache 本地测试链
 */
contract CarbonTrace {

    // ============ 数据结构 ============

    struct Enterprise {
        string enterpriseId;
        string name;
        string stage;       // RAW_MATERIAL, CELL_MANUFACTURING, PACK_ASSEMBLY, RECYCLING
        bytes publicKey;    // ECDSA 公钥
        bool verified;
    }

    struct CarbonBlock {
        string batteryId;
        string stage;           // 生命周期阶段
        uint8 stageOrder;       // 阶段顺序 1-6
        string enterpriseId;    // 提交企业
        bytes32 dataHash;       // 碳排放数据哈希
        bytes32 prevBlockHash;  // 前一区块哈希
        bytes32 blockHash;      // 当前区块哈希
        uint256 timestamp;      // 上链时间戳
    }

    struct EmissionFactor {
        string material;
        uint256 factor;         // 存储为整数（实际值×100）
        string unit;
        string source;
    }

    // ============ 存储 ============

    mapping(string => Enterprise) public enterprises;
    mapping(string => bytes32[]) private batteryChains;  // 电池ID → 区块哈希列表
    mapping(bytes32 => CarbonBlock) public blocks;       // 区块哈希 → 区块
    mapping(string => EmissionFactor) public factors;
    string[] public factorKeys;
    string[] public enterpriseList;

    // ============ 事件 ============

    event EnterpriseRegistered(string indexed enterpriseId, string stage);
    event BlockAdded(string indexed batteryId, bytes32 indexed blockHash, string stage, uint256 timestamp);
    event FactorSet(string material, uint256 factor);
    event ChainVerified(string indexed batteryId, bool valid, string message);

    // ============ 企业注册 ============

    function registerEnterprise(
        string memory enterpriseId,
        string memory name,
        string memory stage,
        bytes memory publicKey
    ) public {
        require(bytes(enterprises[enterpriseId].enterpriseId).length == 0, "Already registered");

        enterprises[enterpriseId] = Enterprise({
            enterpriseId: enterpriseId,
            name: name,
            stage: stage,
            publicKey: publicKey,
            verified: true
        });
        enterpriseList.push(enterpriseId);

        emit EnterpriseRegistered(enterpriseId, stage);
    }

    function getEnterprise(string memory enterpriseId) public view returns (Enterprise memory) {
        return enterprises[enterpriseId];
    }

    // ============ 排放因子设置（管理员） ============

    function setEmissionFactor(
        string memory material,
        uint256 factor,
        string memory unit,
        string memory source
    ) public {
        factors[material] = EmissionFactor({
            material: material,
            factor: factor,
            unit: unit,
            source: source
        });
        factorKeys.push(material);

        emit FactorSet(material, factor);
    }

    function getEmissionFactor(string memory material) public view returns (uint256, string memory, string memory) {
        EmissionFactor memory f = factors[material];
        return (f.factor, f.unit, f.source);
    }

    // ============ 碳足迹上链 ============

    function addBlock(
        string memory batteryId,
        string memory stage,
        uint8 stageOrder,
        string memory enterpriseId,
        bytes32 dataHash
    ) public returns (bytes32) {
        require(bytes(enterprises[enterpriseId].enterpriseId).length > 0, "Enterprise not registered");

        bytes32 prevHash = bytes32(0);
        bytes32[] storage chain = batteryChains[batteryId];
        if (chain.length > 0) {
            prevHash = chain[chain.length - 1];
        }

        bytes32 blockHash = keccak256(abi.encodePacked(
            batteryId, stage, enterpriseId, dataHash, prevHash, block.timestamp
        ));

        blocks[blockHash] = CarbonBlock({
            batteryId: batteryId,
            stage: stage,
            stageOrder: stageOrder,
            enterpriseId: enterpriseId,
            dataHash: dataHash,
            prevBlockHash: prevHash,
            blockHash: blockHash,
            timestamp: block.timestamp
        });

        chain.push(blockHash);

        emit BlockAdded(batteryId, blockHash, stage, block.timestamp);
        return blockHash;
    }

    // ============ 查询 ============

    function getChainLength(string memory batteryId) public view returns (uint256) {
        return batteryChains[batteryId].length;
    }

    function getBlockByIndex(string memory batteryId, uint256 index) public view returns (CarbonBlock memory) {
        bytes32[] storage chain = batteryChains[batteryId];
        require(index < chain.length, "Index out of bounds");
        return blocks[chain[index]];
    }

    function getFullChain(string memory batteryId) public view returns (CarbonBlock[] memory) {
        bytes32[] storage chain = batteryChains[batteryId];
        CarbonBlock[] memory result = new CarbonBlock[](chain.length);
        for (uint256 i = 0; i < chain.length; i++) {
            result[i] = blocks[chain[i]];
        }
        return result;
    }

    // ============ 链完整性验证 ============

    function verifyChain(string memory batteryId) public view returns (bool, string memory) {
        bytes32[] storage chain = batteryChains[batteryId];
        if (chain.length == 0) {
            return (false, "Empty chain");
        }
        if (chain.length == 1) {
            return (true, "Single block - valid");
        }

        for (uint256 i = 1; i < chain.length; i++) {
            CarbonBlock memory current = blocks[chain[i]];
            CarbonBlock memory previous = blocks[chain[i - 1]];

            // 验证哈希链接
            if (current.prevBlockHash != previous.blockHash) {
                return (false, string(abi.encodePacked("Chain broken at block ", i)));
            }

            // 重算并验证当前块哈希
            bytes32 expectedHash = keccak256(abi.encodePacked(
                current.batteryId,
                current.stage,
                current.enterpriseId,
                current.dataHash,
                current.prevBlockHash,
                current.timestamp
            ));
            if (expectedHash != current.blockHash) {
                return (false, string(abi.encodePacked("Data tampered at block ", i)));
            }
        }

        return (true, "Chain integrity verified");
    }

    // ============ 统计 ============

    function getTotalBlocks() public view returns (uint256) {
        uint256 total = 0;
        for (uint256 i = 0; i < enterpriseList.length; i++) {
            // 遍历所有电池（简化：只返回有链的统计）
        }
        return total;
    }
}
