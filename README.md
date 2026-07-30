# Bitcoin Testnet4 交易构造、交易逐比特与区块逐字节解析

## 项目简介

本项目为区块链课程小组实验作业，围绕 Bitcoin 的“节点—钱包—UTXO—交易—区块—Merkle Tree—PoW”完整数据链路展开。

小组在 Bitcoin Testnet4 上部署并同步全节点，创建测试网钱包和 P2PKH 地址，领取测试币后手工构造、签名、验证并广播一笔原始交易。在交易确认后，导出该交易及其所在完整区块的原始十六进制数据，并使用 Python 将交易逐字段、逐字节、逐 bit 解析，将完整区块逐字节解析，独立验证 TXID、手续费、Merkle Root、区块哈希和 PoW。

项目仅使用测试网资产，不涉及 Bitcoin 主网资金。完整实验过程、理论分析、运行截图和结果讨论见 [实验报告 PDF](report/report.pdf)。

## 主要工作

1. 部署 Bitcoin Core Testnet4 全节点，启用 RPC 和 `txindex` 并完成同步。
2. 创建测试网钱包与 Legacy P2PKH 地址，领取并筛选可用 UTXO。
3. 手工设计交易的收款、找零和手续费，完成构造、签名、内存池预检查与广播。
4. 编写交易解析器，对原始交易的字段、字节序、CompactSize 和脚本进行解析，并生成 1,800 行独立 bit 映射。
5. 编写区块解析器，解析完整区块、区块头、全部交易和 Coinbase，并验证 Merkle Root 与 PoW。
6. 保存 Bitcoin Core 原始数据、解析结果、实验截图和终端记录，完成实验报告。

## 小组成员与任务分工

| 成员 | 学号 | 主要职责 | 具体分工 |
| --- | --- | --- | --- |
| 孙增吉（组长） | 202300460070 | 总体方案与实验集成 | 制定技术路线；部署 Testnet4 节点并配置 RPC、`txindex`；创建钱包和地址；领取测试币；构造、签名、验证和广播交易；管理实验数据；集成解析程序并完成结果复核。 |
| 王浩博 | 202322460131 | 交易解析与脚本分析 | 分析交易序列化、CompactSize 和字节序；完成交易逐字节及逐 bit 映射；将 `scriptSig` 的 DER Sequence、R、S、SIGHASH 与压缩公钥完整拆解；分析 P2PKH `scriptPubKey`；计算 TXID/WTXID；核验输入、输出和手续费。 |
| 衣洪顺 | 202322460128 | 区块解析与共识验证 | 解析完整区块和 80 字节区块头；遍历全部交易并定位实验交易；识别 Coinbase、区块高度和 Witness Commitment；重算 Merkle Root、区块哈希及 PoW target。 |
| 邓方旭 | 202300460162 | 测试、证据整理与文档 | 整理命令、日志和截图；设计边界检查与一致性测试；核对输出文件；汇总问题及解决过程；完成图表、参考文献、附录和报告排版。 |

## 项目结构

```text
.
├─ README.md       项目说明、成员分工和运行方法
├─ .gitignore      Git 提交排除规则
├─ src/            Python 交易与区块解析程序
│  ├─ bitcoin_parser_common.py  公共读取、哈希、脚本和交易解析逻辑
│  ├─ transaction_parser.py     原始交易逐字段、逐字节、逐 bit 解析器
│  └─ block_parser.py           完整区块解析与共识验证程序
├─ tests/          bit 覆盖、DER 严格编码和已知交易回归测试
├─ raw/            Bitcoin Core 导出的原始交易、区块及 RPC 数据
├─ output/         程序生成的字段表、字节映射和验证结果
├─ evidence/       实验过程截图与终端记录
└─ report/         LaTeX 报告源码、图片、构建脚本和最终 PDF
```

以下本地目录和文件不属于 GitHub 提交内容，已通过 `.gitignore` 排除：

- `wallet_backups/`：测试网钱包备份，包含潜在敏感信息；
- `tmp/`：报告生成与检查过程中的临时文件；
- `deliverables/`：与 `report/` 重复的导出副本；
- Python 缓存、LaTeX 中间文件和不必要的钱包本地元数据。

## 关键实验结果

| 项目 | 结果 |
| --- | --- |
| 实验交易 TXID | `33bbe13a4927cc363a31294c6ad466e6393e24bd1ef284b67513ba95fdad09ae` |
| 原始交易 | 225 字节 = 1,800 bit，1 个输入、2 个输出，手续费 1,000 sat |
| 逐 bit 覆盖 | 1,800/1,800，global bit offset 0～1,799，无缺失、无重复 |
| DER 解析 | Sequence、32-byte R、32-byte S、Low-S、SIGHASH_ALL、33-byte 压缩公钥均验证通过 |
| 区块高度 | 144900 |
| 区块哈希 | `0000000000000000d3385bd54b4d2c69c1c7a362e4ca73565d10bd8b1c4911ca` |
| 完整区块 | 28,330 字节，包含 24 笔交易，实验交易索引为 6 |
| 验证结果 | TXID、手续费、交易数量、Merkle Root、区块哈希和 PoW 均验证通过 |

## 运行方法

### 环境要求

- Python 3.10 或更高版本；
- 解析程序仅使用 Python 标准库，无需安装第三方依赖；
- 重新编译报告需要 XeLaTeX，推荐使用 TeX Live 或 Overleaf。

### 解析原始交易

在项目根目录运行：

```powershell
python .\src\transaction_parser.py .\raw\transaction.hex `
  --expected-txid-file .\raw\txid.txt `
  --verbose2-json .\raw\transaction_verbose2.json `
  --output-dir .\output
```

### 解析完整区块

```powershell
python .\src\block_parser.py .\raw\block.hex `
  --expected-blockhash-file .\raw\blockhash.txt `
  --expected-txid-file .\raw\txid.txt `
  --output-dir .\output
```

程序成功时退出码为 `0`，并在终端输出各项 `PASS`。`output/transaction_bit_map.csv` 为 1,800 行独立 bit 记录；`output/transaction_signature_details.json` 保存 DER Sequence、R、S、Low-S、SIGHASH 和公钥细分结果。其他字段表、逐字节映射、脚本解析和验证结果也保存在 `output/` 中。

### 运行自动测试

```powershell
python -m unittest discover -s tests -v
```

测试覆盖逐 bit 偏移连续性、从 bit 重构原始字节、已知 P2PKH DER 签名拆解，以及非最小 DER 整数拒绝逻辑。

### 编译实验报告

```powershell
powershell -ExecutionPolicy Bypass -File .\report\build.ps1
```

也可以将 `report/` 目录上传至 Overleaf，并选择 XeLaTeX 编译器。

## 安全说明

- 请勿向仓库提交 `wallet_backups/`、钱包私钥、助记词、RPC 密码或其他真实凭据。
- 报告中包含小组成员姓名和学号；公开仓库前应确认成员同意，否则请使用私有仓库并邀请教师访问。
- 如需重新进行实验，应创建全新的测试网钱包，不要复用任何主网钱包或密钥。
