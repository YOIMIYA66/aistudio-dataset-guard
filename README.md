<div align="center">

<img src="https://raw.githubusercontent.com/YOIMIYA66/aistudio-dataset-guard/main/docs/assets/icon.svg" alt="AI Studio Dataset Guard" width="80" height="80" />

# AI Studio Dataset Guard

**给飞桨 AI Studio / 星河社区数据集仓库打造的安全上传守卫 CLI & Python SDK**

上传前预检 · 0–100 数据就绪度审计 · 密钥/PII 隐私扫描 · Git LFS 防护 · 增量同步与断点续传 · 加密锁文件

[![PyPI](https://img.shields.io/pypi/v/aistudio-dataset-guard?style=flat-square&color=0969da&label=PyPI)](https://pypi.org/project/aistudio-dataset-guard/)
[![GitHub Marketplace](https://img.shields.io/badge/GitHub%20Marketplace-AI%20Studio%20Dataset%20Guard-2563eb?style=flat-square&logo=githubactions&logoColor=white)](https://github.com/marketplace/actions/ai-studio-dataset-guard)
[![Python](https://img.shields.io/pypi/pyversions/aistudio-dataset-guard?style=flat-square&color=3776ab&label=Python)](https://pypi.org/project/aistudio-dataset-guard/)
[![CI](https://img.shields.io/github/actions/workflow/status/YOIMIYA66/aistudio-dataset-guard/ci.yml?branch=main&style=flat-square&label=CI)](https://github.com/YOIMIYA66/aistudio-dataset-guard/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT-2ea44f?style=flat-square)](https://github.com/YOIMIYA66/aistudio-dataset-guard/blob/main/LICENSE)

[![Codex Skill](https://raw.githubusercontent.com/YOIMIYA66/aistudio-dataset-guard/main/docs/assets/badges/codex-skill.svg)](https://github.com/YOIMIYA66/aistudio-dataset-guard/blob/main/SKILL.md)
[![Baidu AI Studio](https://raw.githubusercontent.com/YOIMIYA66/aistudio-dataset-guard/main/docs/assets/badges/platform-baidu-ai-studio.svg)](#快速开始)
[![Verified Real Files](https://raw.githubusercontent.com/YOIMIYA66/aistudio-dataset-guard/main/docs/assets/badges/guard-no-lfs-pointer-sha-256-manifest.svg)](#六项安全保障)

**中文** · [English](https://github.com/YOIMIYA66/aistudio-dataset-guard/blob/main/README_EN.md) · [工作原理](#工作原理) · [快速开始](#快速开始) · [命令矩阵](#命令矩阵) · [系统架构](#系统架构) · [安全保障](#六项安全保障) · [Python SDK](#python-sdk) · [Changelog](https://github.com/YOIMIYA66/aistudio-dataset-guard/blob/main/CHANGELOG.md)

</div>

---

`aistudio-sdk` 解决“怎么把文件传上去”，`aistudio-dataset-guard` 解决的是工程落地里最容易踩坑的事：**绝不静默上传坏文件、泄露密钥或 Git LFS Pointer，绝不无授权删除远端数据；大目录也能并发体检、清洗分片、断点续传，并产出可复现的加密锁文件与回执。**

## 工作原理

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/YOIMIYA66/aistudio-dataset-guard/main/docs/assets/diagrams/guarded-upload-workflow-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/YOIMIYA66/aistudio-dataset-guard/main/docs/assets/diagrams/guarded-upload-workflow-light.svg" />
    <img alt="AI Studio Dataset Guard 受保护发布工作流" src="https://raw.githubusercontent.com/YOIMIYA66/aistudio-dataset-guard/main/docs/assets/diagrams/guarded-upload-workflow-light.svg" width="100%" />
  </picture>
</p>

<p align="center">
  <sub>三阶段受保护发布闭环：离线质检清洗 → 写前预检与 TOCTOU 快照传输（任一异常零脏写中止）→ 上传后严格校验与加密锁文件固化（自适应 GitHub 亮/暗主题）。</sub>
</p>

## 为什么选择 `aistudio-dataset-guard`

| 能力维度 | 官方 `aistudio-sdk` | `aistudio-dataset-guard` |
| :--- | :---: | :---: |
| 基础数据集上传 | ✅ | ✅ |
| 本地 LFS 指针拦截 + 远端 `.gitattributes` 两阶段防护与自动回滚 | ❌ | ✅ |
| 0–100 发布就绪度审计（`audit --html` 自包含报告 / `--sarif` 2.1.0） | ❌ | ✅ |
| 零依赖流式密钥 / PII 隐私扫描与原子脱敏（`scan --redact --apply`） | ❌ | ✅ |
| 深度体检、自动修复、语料过滤、RFC-4180 流式分片与格式互转 | ❌ | ✅ |
| 增量同步计划（`sync`）、原子拉取校验（`pull`）与 JSON / SQLite WAL 断点续传 | ❌ | ✅ |
| TOCTOU 本地快照保护 + 上传后精确 Git blob SHA 校验 + Manifest 授权清理 | ❌ | ✅ |
| 加密锁文件（`lock` / `--remote` 零下载漂移校验）+ 完整类型标注 Python SDK | ❌ | ✅ |

---

## 真实产物预览

<p align="center">
  <img alt="aistudio-guard audit --html 自包含发布就绪度报告" src="https://raw.githubusercontent.com/YOIMIYA66/aistudio-dataset-guard/main/docs/assets/screenshots/audit-html-report.png" width="96%" />
</p>
<p align="center">
  <sub><code>aistudio-guard audit --html</code> 生成的零依赖自包含 HTML 就绪度报告：0–100 评分卡、KPI 汇总、扩展名分布、PII 脱敏告警与隐形零宽投毒明细。</sub>
</p>

<p align="center">
  <img alt="GitHub Action Sticky PR 评论与增量回归门禁" src="https://raw.githubusercontent.com/YOIMIYA66/aistudio-dataset-guard/main/docs/assets/screenshots/pr-sticky-comment.png" width="96%" />
</p>
<p align="center">
  <sub>官方 GitHub Action 渲染的 Sticky PR 评审评论：覆盖跨切分/评测集泄露、质量探针、Findings 明细、<code>Dataset Diff</code> 与 <code>Quality Regression Gate</code> 增量回归门禁。</sub>
</p>

---

## 安装与配置

仅依赖 `requests`，无额外重型运行时依赖，支持 Python 3.9 – 3.13（通过 `mypy --strict` 与 Ubuntu / Windows 跨平台 CI 门禁）。

```bash
# 推荐：使用 pipx 隔离安装
pipx install aistudio-dataset-guard

# 或使用 pip 安装（如需 Parquet 流式体检/画像/扫描/互转，可选安装 [parquet] 扩展）
pip install aistudio-dataset-guard
pip install "aistudio-dataset-guard[parquet]"
```

安装后同时提供三个等价入口：`aistudio-dataset-guard`（主命令）、`aistudio-guard`（短别名）以及 `python -m aistudio_dataset_guard`。

配置访问凭证（仅在访问远端仓库时需要；本地体检、清洗、隐私扫描均完全离线运行）：

```powershell
# PowerShell
$env:AISTUDIO_ACCESS_TOKEN = "your_token_here"
```

```bash
# Bash / Zsh
export AISTUDIO_ACCESS_TOKEN="your_token_here"
```

---

## 快速开始

### 1. 初始化与一站式发布前质检（纯本地只读）

```bash
# 生成 .aistudio-guard.toml 与 .guardignore 模板
aistudio-guard init ./processed --repo-id <owner>/<dataset-repo>

# 一站式 0-100 就绪度评分，导出自包含 HTML 报告与 SARIF 2.1.0（可接入 GitHub Code Scanning）
aistudio-guard audit ./processed --html readiness.html --sarif audit.sarif

# 或一条声明式流水线串联 fix -> scan -> check -> stats -> audit -> card -> lock（默认 dry-run，加 --apply 落地）
aistudio-guard pipeline ./processed --steps fix,scan,check,stats,audit,card,lock

# 单独做深度体检 / 密钥与 PII 隐私扫描 / 数据集画像
aistudio-guard check ./processed --deep --format table --fail-on-warning
aistudio-guard scan ./processed --redact --apply
aistudio-guard stats ./processed --format markdown
```

### 2. 数据清洗、格式互转与超大文件分片

```bash
# 自动修复 UTF-8 BOM、CRLF 换行、空行与 JSONL 重复行（默认预览，加 --apply 生效）
aistudio-guard fix ./processed --dedupe-jsonl --apply

# 流式清洗 JSONL 语料（长度过滤 + 必需字段校验 + 归一化近似去重）
aistudio-guard filter ./raw.jsonl --output ./clean.jsonl --min-chars 10 --require-keys instruction,output --dedupe-normalized

# 超大 JSONL / CSV / TSV 流式分片（保留 RFC-4180 多行引号字段与表头）
aistudio-guard split ./processed/big.jsonl --max-mb 40 --output-dir ./processed/shards

# 零依赖格式互转与确定性 train/val 划分
aistudio-guard convert ./raw.csv --output ./train.jsonl --to openai
aistudio-guard sample ./train.jsonl --output ./train_split.jsonl --val-ratio 0.1 --seed 42
```

### 3. 受保护上传、增量同步与原子拉取

```bash
# 受保护上传闭环：自动跳过未变更文件 + 断点续传 + 上传后精确 SHA 校验 + 快照绑定加密回执
aistudio-guard upload ./processed --skip-unchanged --state-file .upload-state.sqlite3 --resume --verify --receipt upload-receipt.json

# Terraform 风格同步计划：先预览 ADD / UPDATE / SKIP / REMOTE_ONLY，确认后再 --apply
aistudio-guard sync ./processed --format table
aistudio-guard sync ./processed --apply --verify --receipt sync-receipt.json

# 并发增量拉取远端数据（临时区暂存 + 拦截 LFS 指针 + 逐文件 SHA 校验后原子落盘）与远端浏览
aistudio-guard pull ./local_copy --repo-id <owner>/<dataset-repo> --workers 8
aistudio-guard ls --prefix data/ --format table
```

> [!TIP]
> **大批量文件上传建议**：将 `--state-file` 后缀指定为 `.sqlite3` 或 `.db` 即可启用零依赖 SQLite WAL 状态库（单行 O(1) 原子提交），配合 `--resume` 会在跳过前自动核验远端 Git blob 一致性，避免远端被删除或漂移后误跳过。

### 4. 可复现锁文件、版本对比与环境自检

```bash
# 生成加密锁文件，并支持本地校验或 --remote 零下载远端漂移校验
aistudio-guard lock ./processed --output dataset.lock.json
aistudio-guard lock ./processed --verify dataset.lock.json
aistudio-guard lock --verify dataset.lock.json --remote

# 对比两个目录或两份锁文件的增删改与字节增量
aistudio-guard diff v1/dataset.lock.json v2/dataset.lock.json --format table

# 自动生成带真实文件清单与脱敏样本 Schema 的 Dataset Card、环境自检与补全脚本
aistudio-guard init-card ./processed --output ./processed/README.md
aistudio-guard doctor --repo-id <owner>/<dataset-repo>
aistudio-guard completion bash   # 也支持 zsh / powershell
```

> [!IMPORTANT]
> **机器可读契约**：任意子命令加上 `--json` 后，**`stdout` 只输出一份合法 JSON 文档**，进度与诊断日志全部走 `stderr`，且 Access Token 在人类可读输出、错误日志与 JSON 字段中强制全通道脱敏。

---

## 命令矩阵

共内置 **22 个子命令**，按工作流阶段分组：

### 数据体检与隐私安全

| 子命令 | 说明 | 写远端 |
| --- | --- | :---: |
| `audit <path>` | 一站式 **0–100 发布就绪度评分**（深度体检 + 隐私扫描 + 画像），导出 `--html` 与 `--sarif` | 否 |
| `pipeline <dir>` | 声明式 fail-fast 准备流水线，默认按 `fix,scan,check,stats,audit,card,lock` 串联并复用缓存 | 否 |
| `check <path>` | 只读预检（LFS Pointer、`.gitattributes` 风险、远端冲突；`--deep` 深度体检） | 否 |
| `scan <path>` | O(1) 内存流式密钥与 PII 隐私扫描（PEM 私钥/常见 API Key/邮箱/手机号/身份证），支持 `--redact --apply` | 否 |
| `stats <path>` | 零依赖 ML 数据集画像（记录数、重复率、CJK 感知 Token 估算、CSV 列空值率） | 否 |

### 数据清洗与格式转换

| 子命令 | 说明 | 写远端 |
| --- | --- | :---: |
| `fix <path>` | 原子修复 UTF-8 BOM、CRLF 换行、JSONL 空行及精确重复行（默认预览，`--apply` 落地） | 否 |
| `filter <file>` | 流式清洗 JSONL 语料（长度上下限、必需字段、归一化近似去重、坏行隔离） | 否 |
| `split <file>` | 零依赖流式分片超大 `.jsonl` / `.csv` / `.tsv`（保留 RFC-4180 多行引号字段与表头，出错自动清理残片） | 否 |
| `convert <file>` | 零依赖互转 JSONL、JSON、CSV、TSV、OpenAI Chat JSONL 与 ShareGPT JSONL | 否 |
| `sample <file>` | 固定随机种子的确定性抽样与一键 `train` / `val` 数据集划分 | 否 |

### 受保护上传、同步与远端审计

| 子命令 | 说明 | 写远端 |
| --- | --- | :---: |
| `upload <path>` | 预检 → TOCTOU 快照 → 并发上传 → 严格 SHA 校验，支持 `--skip-unchanged`、`--resume`、`--receipt` | 是 |
| `sync <dir>` | 对比本地与远端 Git blob SHA，输出 `ADD / UPDATE / SKIP / REMOTE_ONLY` 计划（写前自动做 LFS 预检） | 仅 `--apply` |
| `pull <dest>` | 并发增量拉取远端数据集，强制拦截 LFS 指针、阻止符号链接逃逸并全量校验后原子落盘 | 否（写本地） |
| `verify <path>` | 并发审计远端字节数、`is_lfs=False`、非指针正文、Git blob SHA 与 `.gitattributes` 规则 | 否 |
| `ls` | 免下载列出远端仓库文件、大小与 Git blob SHA（支持 `--prefix` 与 `--format table`） | 否 |
| `clean` | 按 SHA-256 Manifest 预览、校验并 `--apply` 删除远端文件（支持 `--prefix` 与 `--backslash`） | 仅 `--apply` |

### 锁文件、配置与工程辅助

| 子命令 | 说明 | 写远端 |
| --- | --- | :---: |
| `init [dir]` | 一键生成 `.aistudio-guard.toml` 与 `.guardignore` 起步模板 | 否 |
| `lock <dir>` | 流式双哈希生成/校验 `dataset.lock.json`（SHA-256 + Git blob SHA，支持 `--remote` 且自动排除自身） | 否 |
| `diff <a> <b>` | 并发哈希对比任意两个本地目录或 `dataset.lock.json` 快照及字节增量 | 否 |
| `init-card <dir>` | 扫描真实文件清单、体积、行数与脱敏样本 Schema，自动生成标准 Dataset Card | 否 |
| `doctor` | 解释器、依赖、配置文件、Token、端点连通性及可选 `--repo-id` 健康自检 | 否 |
| `completion` | 生成 `bash` / `zsh` / `powershell` Shell 自动补全脚本 | 否 |

---

## 系统架构

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/YOIMIYA66/aistudio-dataset-guard/main/docs/assets/diagrams/system-architecture-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/YOIMIYA66/aistudio-dataset-guard/main/docs/assets/diagrams/system-architecture-light.svg" />
    <img alt="AI Studio Dataset Guard 系统架构与安全边界" src="https://raw.githubusercontent.com/YOIMIYA66/aistudio-dataset-guard/main/docs/assets/diagrams/system-architecture-light.svg" width="100%" />
  </picture>
</p>

| 分层 | 核心模块（`src/aistudio_dataset_guard/`） | 职责边界 |
| :--- | :--- | :--- |
| **CLI & SDK 入口** | `cli.py`, `_cli_*.py`, `sdk.py`, `engine.py`, `ci_comment.py`, `formatting.py`, `reporters.py`, `models.py` | 薄入口 `cli.py` + 5 个内部命令子模块（22 个子命令）、`GuardClient` 编程接口、统一快照绑定上传/同步执行引擎、GitHub Action PR 评论渲染器、单文档 `--json` 契约与 Token 脱敏 |
| **离线准备与审计** | `pipeline.py`, `security.py`, `inspector.py`, `validators.py`, `leakage.py`, `quality.py`, `archives.py`, `regression.py`, `parquet_io.py`, `sanitizer.py`, `transform.py`, `profiler.py`, `sarif.py`, `ignore.py` | 0–100 就绪度评分、跨切分精确/SimHash 近似泄露与评测集污染检测、BiDi/零宽隐形投毒拦截与语料退化探针、`.jsonl.gz`/WebDataset 流式体检与清洗闭环、SFT/DPO/Tools Schema 与多模态校验、基线回归门禁、可选 Parquet 流式处理与 HTML/SARIF 报告 |
| **写前安全守卫** | `lfs.py`, `snapshot.py`, `manifest.py`, `cleanup.py` | 本地/远端 LFS 拦截、TOCTOU 源文件身份绑定、SHA-256 两阶段授权 Manifest |
| **校验与复现引擎** | `verifier.py`, `receipt.py`, `lifecycle.py` | 上传后严格 Git blob SHA 核验、快照绑定回执、长连接 SQLite WAL 状态库与 5 字段本地摘要缓存、原子 `pull` 与 `diff` |
| **弹性传输层** | `client.py`, `config.py`, `paths.py`, `exceptions.py` | HTTP 连接池、远端目录树 $O(D)$ 批量索引、AIMD 自适应并发与在途字节流控、共享 `_RateLimitGate` 429 门控、幂等 SHA-1 写入恢复与确定性退出码 |

> [!TIP]
> **v1.6.2 正确性硬化亮点**：全面修复外部深度复审检出的全部 8 项正确性与一致性问题——独立 `verify`（CLI 与 SDK）强制核验精确 Git blob SHA 并复用摘要缓存；显式 `--benchmark` 空目录/空文件/全坏行不再静默满分而是触发 `benchmark_incomplete` 阻断；`--exclude`/`.guardignore` 完整贯通流式 Dataset Card 与 SDK `run_pipeline` 锁文件；统一 `min_score` 与 `baseline-report` 最终 `ready` 判定贯通 CLI/JSON/HTML/PR 评论/Action；修复 `action.yml` 同时固定版本与开启 Parquet 时的 pip 拼接错误；修正 `leakageRatio` 分子分母口径并消除 `pipeline check,audit` 重复分析（详见 [docs/github-action.md](https://github.com/YOIMIYA66/aistudio-dataset-guard/blob/main/docs/github-action.md)）。

完整模块契约与 `--json` Schema 请参阅 [docs/architecture.md](https://github.com/YOIMIYA66/aistudio-dataset-guard/blob/main/docs/architecture.md)。

---

## 六项安全保障

1. **上传前预检（Preflight）**：目标冲突、目录覆盖、远端 SHA 漂移、误传 `.gitattributes`、坏 JSONL/CSV 与本地 LFS 指针——全部在写入前拦截，CLI 与 SDK 四条写入路径全覆盖。
2. **Git LFS 两阶段防护与回滚**：精准识别 `.gitattributes` 中针对 `.jsonl` / `.json` / `.csv` / `.tsv` / `.txt` 的 `filter=lfs` 规则（兼容空格/Tab、引号与大小写）；修改必须经过“预览 → 校验原 SHA 与 manifest digest → 确认写入”，写失败自动回滚原内容。
3. **TOCTOU 本地快照保护**：上传前绑定源文件身份（`dev/ino/size/mtime/ctime`），读取前后二次校验，上传期间文件被修改或替换为符号链接立即以退出码 `30` 中止。
4. **上传后严格校验与状态驱逐（Post-Upload Verify）**：逐文件核对远端字节数、`is_lfs=False`、正文非 LFS Pointer 与精确 Git blob SHA，并复查 `.gitattributes`；校验失败项自动从断点续传 `completed` 驱逐至 `failed`，回执直接哈希已发送快照字节。
5. **Manifest SHA-256 授权清理**：`clean` 仅允许删除 manifest 中列明的 `path + sha`；digest 不符、仓库不符或越出授权前缀一律以退出码 `40` 拒绝。
6. **高并发韧性与可审计输出**：连接池复用、共享 `HTTP 429` 限流门控与 `Retry-After` 退避、幂等 SHA-1 写入恢复、原子文件写入、`--json` 机器契约与全通道 Token 脱敏。

---

## 真实 AI Studio 线上实测基准

以下数据实测于真实飞桨 AI Studio 数据集仓库（`v1.6.1`，Python 3.11 / Windows，默认 `--upload-workers 1` + `--workers 8`，开启 `--verify`、`--state-file .sqlite3` 与 `--cache-file .sqlite3`；官方 `pytest -m live` 2 项线上测试 2.91s 全通过）：

| 实测场景 | 数据规模 | 真实耗时 | 关键遥测与工程表现 |
| :--- | :--- | :---: | :--- |
| **首次受保护上传 + 严格校验**（`upload --verify`） | 50 文件 × ~8 KiB（5 子目录） | **138.47 s** | `treeIndexUsed=true`，**省去 50 次远端预检请求**；SQLite WAL 状态库仅 36 KB；0 限流告警 |
| **零变更二次同步 / 续传**（`--skip-unchanged --resume`） | 同上 50 文件 | **3.66 s** | 0 文件重传，相对冷上传提速 **37.8×** |
| **增量差量同步**（`sync --apply --verify`） | 改 5 个 + 增 5 个（跳过 45 个） | **42.86 s** | 仅提交并校验 10 个变更文件，相对全量提速 **3.2×** |
| **零下载远端锁校验**（`lock --verify --remote`） | 55 个远端文件 | **3.83 s** | 免下载正文直接核验全部 Git blob SHA 并精准检出根仓额外文件漂移 |
| **大分片上传 + 流式溢出 + 校验**（`upload --verify`） | 10 × 2 MiB（20 MiB） | **56.66 s** | 0.35 MiB/s；16 MiB 内存上限自动生效（`stagedInMemoryFiles=8`, `streamedOnDemandFiles=2`） |
| **8 并发原子拉取校验**（`pull --workers 8`） | 10 × 2 MiB（20 MiB） | **11.60 s** | **1.72 MiB/s**，10/10 文件阻断 LFS 指针并逐文件 SHA 校验后原子落盘 |

> [!NOTE]
> **线上调优建议**：实测发现 AI Studio 底层 Gitea Contents API 在同一分支并发提交（如 `--upload-workers 8`）时会触发服务端分支锁争用（HTTP 500）。因此生产环境请保持默认的 **`--upload-workers 1`（串行提交零冲突）+ `--workers 8`（预检、校验、远端锁、拉取全并发）** 组合，并在大批量上传时启用 `--state-file .sqlite3 --skip-unchanged --resume`。

---

## 项目级配置与 `pre-commit` 集成

在数据集仓库根目录放置 `.aistudio-guard.toml`（或写入 `pyproject.toml` 的 `[tool.aistudio-guard]`），所有命令自动继承默认值，免去重复传参：

```toml
repo_id = "Owner/my-dataset"
branch = "master"
workers = 8
verify = true
skip_unchanged = true
ignore = ["*.tmp", ".DS_Store", "__pycache__/"]
```

配合目录内的 `.guardignore`（类似 `.gitignore` 语法）可自动排除临时文件与缓存目录。

在 `.pre-commit-config.yaml` 中加入以下 Hook，可在 `git commit` 前自动拦截 LFS 指针残留与坏数据：

```yaml
repos:
  - repo: https://github.com/YOIMIYA66/aistudio-dataset-guard
    rev: v1.6.2
    hooks:
      - id: aistudio-guard-check
```

---

## Python SDK

完整支持 PEP 561 类型注解（内置 `py.typed`，通过 `mypy --strict`）：

```python
from aistudio_dataset_guard import GuardClient

# 自动读取当前或上级目录的 .aistudio-guard.toml
guard = GuardClient("Owner/my-dataset", branch="master", workers=8)

# 1. 本地深度体检与远端文件浏览
findings = guard.check("./processed", deep=True, remote=False)
remote_files = guard.ls(prefix="data/")

# 2. 增量同步计划与受保护上传（支持 SQLite WAL 状态库与快照绑定加密回执）
plan = guard.plan_sync("./processed")
uploaded = guard.upload(
    "./processed",
    skip_unchanged=True,
    state_file=".upload-state.sqlite3",
    resume=True,
    receipt_path="receipt.json",
)

# 3. 锁文件生成与零下载远端漂移校验
guard.write_lock("./processed", "dataset.lock.json", force=True)
drifts = guard.verify_remote_lock("dataset.lock.json")
```

---

## 运维与开发参考

<details>
<summary><strong>确定性退出码表（适合 CI / 自动化脚本判定）</strong></summary>

| 退出码 | 含义 |
| :---: | --- |
| `0` | 全部通过 |
| `1` | 远端 API 或本地 IO 失败 |
| `2` | 参数、仓库标识或环境配置错误 |
| `10` | 预检拦截（LFS 风险、目标冲突、质检未过、需要授权确认） |
| `20` | 上传后远端校验或锁文件校验失败 |
| `30` | 本地快照漂移（上传期间源文件被改动） |
| `40` | Manifest SHA-256 授权校验失败 |

</details>

<details>
<summary><strong>旧版单脚本兼容说明</strong></summary>

0.1.0 之前的单脚本用法 100% 保留：所有旧 flag 与 TAB 输出协议完全不变，`scripts/upload_real_files.py` 作为薄壳直接转发到同一 CLI 引擎。

</details>

<details>
<summary><strong>本地开发与测试</strong></summary>

```bash
pip install -e ".[dev]"
ruff check src tests
python -m mypy
pytest --cov=aistudio_dataset_guard

# 可选：针对真实 AI Studio 仓库运行只读在线集成测试
AISTUDIO_LIVE_TEST=1 AISTUDIO_ACCESS_TOKEN=... AISTUDIO_LIVE_REPO_ID=Owner/repo pytest -m live -v
```

</details>

---

## License

[MIT](https://github.com/YOIMIYA66/aistudio-dataset-guard/blob/main/LICENSE)
