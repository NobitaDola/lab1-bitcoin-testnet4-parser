# Bitcoin Testnet4 课程作业一实验报告（LaTeX）

## 文件说明

- `main.tex`：完整 LaTeX 源码，正文内容来自原 Word 报告。
- `images/`：山东大学校徽和 `evidence` 文件夹中的 33 张实验截图。
- `report.pdf`：GitHub 中使用的稳定链接版最终 PDF。
- `Bitcoin_Testnet4_实验报告.pdf`：与 `report.pdf` 内容相同的中文文件名副本。
- `build.ps1`：Windows 下的双遍 XeLaTeX 编译脚本。

## 编译

在 PowerShell 中运行：

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
```

也可将整个目录上传至 Overleaf，并选择 XeLaTeX 编译器。

## 结构调整

- 封面课程、学院、四名成员、学号和日期与指定模板一致。
- 原“成员及任务分工”移动为附录 B；原附录 B–E 顺延为附录 C–F。
- `evidence` 中的 33 张截图均已插入对应实验步骤。
- 新增 1,800 行逐 bit 映射定义、覆盖证明，以及 DER Sequence/R/S/SIGHASH/公钥的结构化解析结果。
- 课程作业任务说明使用已有图片；未对不存在的实验过程伪造截图。
- 原始交易、区块头和区块 Hex 图位使用项目 `raw` 目录中的真实数据排版。
