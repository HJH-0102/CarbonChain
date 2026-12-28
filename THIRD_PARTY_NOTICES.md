# 第三方许可与署名

根目录的 [MIT 许可证](LICENSE) 适用于 CarbonChain 自有代码。仓库中带有独立 SPDX 声明的文件和下列第三方素材适用各自的条款。

| 内容 | 来源及许可证 |
| --- | --- |
| `backend/fonts/` 下的 Noto Sans SC 及证书字形子集 | Adobe，按 [SIL OFL 1.1](LICENSES/OFL-NotoSansSC.txt) 分发。OTF 的内嵌版权行为 © 2014–2020 Adobe。 |
| `contracts/CarbonPassportRegistryV4.sol` | 标准部署使用的链上登记合约，采用 [Apache-2.0](LICENSES/Apache-2.0.txt)。 |
| `contracts/AttestationSetV1Reference.sol` | 声明集合参考实现，供合约一致性测试使用，采用 [Apache-2.0](LICENSES/Apache-2.0.txt)。 |
| `zk/artifacts/product-setup-v2/Groth16Verifier.sol` 及 `zk/artifacts/` 顶层的 Groth16 验证器源码 | setup-v2 验证器用于标准部署，顶层验证器用于开发与复核。源码的 SPDX 许可为 [GPL-3.0](LICENSES/GPL-3.0.txt)。 |
