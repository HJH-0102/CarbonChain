# CarbonChain 碳链

CarbonChain 是面向动力电池供应链的碳足迹核算与追溯平台。企业按生命周期阶段填报活动数据，监管人员审核记录与证书申请，公众通过碳护照编号或二维码核验证书。

## 功能

- **生命周期管理**覆盖原材料、制造、物流、运营、梯次利用和回收，记录环节交接与责任变更。
- **碳足迹核算**根据活动数据和排放因子计算分阶段排放，并保留原始数据与核算结果之间的证据关系。
- **证据与证书**支持证据包、选择性披露、证书审核、签发和公开核验。
- **链上存证与零知识证明**使用 Besu QBFT 记录证据锚点，并支持碳强度阈值证明。

公开源码版提供碳足迹核算、证据与证书流程、监管管理、链上存证和零知识证明能力。地区数据以列表和统计图表展示。

## 源码与运行

| 目录 | 内容 |
| --- | --- |
| `frontend/` | Vue 3、TypeScript、Vite 前端 |
| `backend/`、`migrations/` | FastAPI 服务、核算模块和 PostgreSQL 迁移 |
| `contracts/`、`zk/` | Solidity 合约、电路源码、合约部署与证明运行所需的公开制品 |
| `protocol/`、`schemas/` | 证据和验证相关格式 |
| `deployment/`、`compose.yaml` | 容器编排、初始化与部署脚本 |
| `tests/`、`frontend/src/` | 后端和前端测试 |

完整系统使用 Linux、Docker Compose v2、Python 3.13 和 Node.js 22。部署按顺序构建前端、生成本地运行配置、迁移数据库、部署链上合约并初始化监管账号。详见[从源码部署](docs/deployment.md)。

本仓库归档 CarbonChain 的公开源码和部署流程。全新部署会初始化空业务库，并生成独立的运行配置。前端构建目录、依赖缓存、业务数据库、证书归档和生产密钥均在仓库外管理。

开发环境可使用 Python 3.12 或 3.13、Node.js 22 和 PostgreSQL。运行后端测试前，将 `CARBONCHAIN_DATABASE_URL` 指向专用的空测试库。CI 会分别验证空库迁移和后端测试。

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -r backend/requirements-dev.txt
python -m pytest -q
```

```sh
cd frontend
npm ci
npm test
npm run build
```

## 许可证

CarbonChain 自有代码采用 [MIT](LICENSE) 许可。第三方代码、生成的验证器和素材遵循各自的许可与署名，见 [第三方许可](THIRD_PARTY_NOTICES.md)。
