# CarbonChain

## 基于联盟链的动力电池全生命周期可信追溯与协同治理系统

[![CarbonChain CI](https://github.com/HJH-0102/CarbonChain/actions/workflows/ci.yml/badge.svg)](https://github.com/HJH-0102/CarbonChain/actions/workflows/ci.yml)
[![自有代码许可证 MIT](https://img.shields.io/badge/Project_Code-MIT-blue.svg)](LICENSE)

CarbonChain 是面向动力电池供应链的碳足迹核算与可信追溯平台，对材料供应、电池制造、物流运输、运营使用、梯次利用和回收再生等环节建立连续的业务记录、碳证据与责任关系。项目以联盟链、版本化碳证据和隐私验证支持企业协作、监管审核及公众核验。

本项目为 **CCF 第五届大学生区块链技术与创新应用竞赛**参赛作品。项目背景、技术方案和测试记录见[项目简介与验证结果](docs/project-profile.md)。

![CarbonChain 竞赛作品主图，展示动力电池生命周期与碳证据、隐私验证、联盟链和组织责任机制](docs/images/carbonchain-cover.jpg)

## 功能

- **全生命周期管理**：记录电池从材料供应、制造、物流、运营到梯次利用和回收的阶段数据及责任交接。
- **碳足迹核算**：按七个计算阶段汇总活动数据和排放因子，保留结果与业务数据的关联。
- **版本化碳证据**：将业务对象、碳结果、来源信息和责任主体组织为可校验的证据版本。
- **选择性披露与隐私验证**：通过 Merkle 证明核验指定证据项，通过 Groth16 零知识证明验证碳强度阈值声明。
- **组织责任与链上可信记录**：使用组织数字签名确认责任，通过 Besu QBFT 许可链锚定关键证据状态，并支持多节点读回核验。
- **企业、监管与公众入口**：分别支持企业业务协作、监管审核和公开碳护照验真。

## 界面展示

截图展示企业管理电池护照和监管审核证书的操作界面。部分画面已裁剪，业务标识已遮盖。

### 企业端 · 电池护照与可信状态

![企业端电池护照管理界面，展示碳强度、证书状态和各阶段审核进度](docs/images/enterprise-passport.webp)

### 监管端 · 证书审核

![监管端证书审核列表，展示规则符合性、上游材料核验状态及审核操作](docs/images/regulator-review.webp)

## 技术实现

| 层次 | 实现 |
| --- | --- |
| 前端 | Vue 3、TypeScript、Vite |
| 后端与数据 | FastAPI、SQLAlchemy、PostgreSQL、Alembic |
| 联盟链与合约 | Hyperledger Besu QBFT、Solidity |
| 选择性披露与零知识证明 | Merkle 证明、Groth16、snarkjs |
| 部署与工程验证 | Docker Compose、GitHub Actions、pytest、Vitest |

目录结构、开发测试命令和完整部署步骤见[从源码部署](docs/deployment.md)。

## 源码与验证

仓库包含前后端源码、数据库迁移、协议与数据结构、合约和证明相关源码、部署脚本及自动化测试。GitHub Actions 验证数据库迁移、后端测试、前端测试与生产构建、依赖审计步骤和合约编译。

竞赛测试报告记录 TE-01 至 TE-18 共 18 项验收全部通过。报告中的专项测试在 2026 年 12 月 3 日的本机隔离环境完成，测得 Groth16 证明生成 99.07 ms、公众证书验真 55.25 ms、四节点链上锚定读回 2.088 s。测试条件、测量口径和其余结果见[项目简介与验证结果](docs/project-profile.md)。

## 许可证

CarbonChain 自有代码采用 [MIT](LICENSE) 许可。第三方代码、生成的验证器和素材遵循各自的许可与署名，见[第三方许可](THIRD_PARTY_NOTICES.md)。
