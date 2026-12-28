<div align="center">

<img src="https://raw.githubusercontent.com/YOIMIYA66/aistudio-dataset-guard/main/docs/assets/icon.svg" alt="AI Studio Dataset Guard" width="80" height="80" />

# AI Studio Dataset Guard

**离线 AI 数据集体检、防泄漏审计与 SHA-256 锁文件工具，内置飞桨 AI Studio 受保护发布引擎**

`平台无关离线检查` · `AI Studio 受保护发布` · `CLI` · `Python SDK` · `GitHub Action` · 仅依赖 `requests`

<p>
  <a href="https://pypi.org/project/aistudio-dataset-guard/"><img src="https://img.shields.io/pypi/v/aistudio-dataset-guard?style=flat-square&color=0969da&label=PyPI" alt="PyPI" /></a>
  <a href="https://github.com/marketplace/actions/ai-studio-dataset-guard"><img src="https://img.shields.io/badge/GitHub%20Marketplace-Action-2563eb?style=flat-square&logo=githubactions&logoColor=white" alt="GitHub Marketplace" /></a>
  <a href="https://pypi.org/project/aistudio-dataset-guard/"><img src="https://img.shields.io/pypi/pyversions/aistudio-dataset-guard?style=flat-square&color=3776ab&label=Python" alt="Python" /></a>
  <a href="https://github.com/YOIMIYA66/aistudio-dataset-guard/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/YOIMIYA66/aistudio-dataset-guard/ci.yml?branch=main&style=flat-square&label=CI" alt="CI" /></a>
  <a href="https://github.com/YOIMIYA66/aistudio-dataset-guard/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-MIT-2ea44f?style=flat-square" alt="License" /></a>
</p>

<p>
  <a href="https://github.com/YOIMIYA66/aistudio-dataset-guard/blob/main/SKILL.md"><img src="https://raw.githubusercontent.com/YOIMIYA66/aistudio-dataset-guard/main/docs/assets/badges/codex-skill.svg" alt="Codex Skill" /></a>
  <a href="#快速开始"><img src="https://raw.githubusercontent.com/YOIMIYA66/aistudio-dataset-guard/main/docs/assets/badges/platform-baidu-ai-studio.svg" alt="Baidu AI Studio" /></a>
  <a href="#核心保障"><img src="https://raw.githubusercontent.com/YOIMIYA66/aistudio-dataset-guard/main/docs/assets/badges/guard-no-lfs-pointer-sha-256-manifest.svg" alt="Verified Real Files" /></a>
</p>

**中文** · [English](https://github.com/YOIMIYA66/aistudio-dataset-guard/blob/main/README_EN.md) · [核心能力](#核心能力) · [安装](#安装) · [快速开始](#快速开始) · [线上实测](#真实-ai-studio-线上实测基准) · [Python SDK](#python-sdk) · [GitHub Action](https://github.com/YOIMIYA66/aistudio-dataset-guard/blob/main/docs/github-action.md) · [更新日志](https://github.com/YOIMIYA66/aistudio-dataset-guard/blob/main/CHANGELOG.md)

</div>

---

## 核心能力

虽然包名源自飞桨 AI Studio，但工具的核心能力清晰分为两层：

- **通用离线数据集工具（平台无关，无需账号与 Token）**：适用于任意本地、Hugging Face、ModelScope、Kaggle 等 AI 数据集的格式深度校验（`check --deep`）、隐私与密钥扫描（`scan`）、跨切分防泄漏与就绪度审计（`audit`）、双哈希锁文件（`lock`）、格式清洗/切分/转换，以及官方 PR 审计 GitHub Action。
- **飞桨 AI Studio 受保护发布引擎（内置远端后端）**：在 `aistudio-sdk` 之上补齐 Git LFS 指针拦截、TOCTOU 快照上传、SQLite WAL 断点续传、增量同步（`sync`）与精确 Git blob SHA 远端验真（`verify`）。

| 维度 | 核心能力 |
| :--- | :--- |
| **正确性** | **离线可用**：`check --deep` 检查 JSONL / CSV / Parquet 格式与本地 LFS 指针，`scan` / `audit` 拦截敏感信息与跨切分泄漏；**AI Studio 远端**：上传/同步时加 `--verify` 核对字节数、LFS 状态和精确 Git blob SHA |
| **可靠性** | **离线可用**：SHA-256 + Git blob SHA 双哈希锁文件与本地防漂移校验；**AI Studio 远端**：本地 TOCTOU 快照绑定、SQLite WAL 断点续传、增量差量同步与 SHA-256 Manifest 授权清理 |
| **性能** | 大文件流式处理、本地摘要缓存、远端目录树批量预检索引、高并发独立验真与原子拉取 |
| **易用性** | 核心运行时仅依赖 `requests`（Python 3.9 – 3.13），提供一致的 CLI、`mypy --strict` Python SDK 与平台无关的官方 GitHub Action |

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/YOIMIYA66/aistudio-dataset-guard/main/docs/assets/diagrams/guarded-upload-workflow-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/YOIMIYA66/aistudio-dataset-guard/main/docs/assets/diagrams/guarded-upload-workflow-light.svg" />
    <img alt="AI Studio Dataset Guard 受保护发布工作流" src="https://raw.githubusercontent.com/YOIMIYA66/aistudio-dataset-guard/main/docs/assets/diagrams/guarded-upload-workflow-light.svg" width="100%" />
  </picture>
</p>
<p align="center">
  <sub>检查 → 写前预检与 TOCTOU 快照传输 → 上传后核验与锁文件固化（自适应 GitHub 亮 / 暗主题）。</sub>
</p>

---

## 安装

```bash
# 推荐：使用 pipx 隔离安装
pipx install aistudio-dataset-guard

# 或使用 pip 安装（如需 Parquet 支持，可选安装 [parquet] 扩展）
pip install aistudio-dataset-guard
pip install "aistudio-dataset-guard[parquet]"
```

安装后同时提供 `aistudio-dataset-guard`、`aistudio-guard`（短别名）与 `python -m aistudio_dataset_guard`。**所有本地检查、审计、锁文件与 GitHub Action 均完全离线运行，无需配置 Token**；仅访问飞桨 AI Studio 远端仓库（`upload` / `sync` / `verify` / `pull` / `ls` / `clean` / `lock --remote`）时需要设置：

```bash
# Bash / Zsh
export AISTUDIO_ACCESS_TOKEN="your_token_here"

# PowerShell
$env:AISTUDIO_ACCESS_TOKEN = "your_token_here"
```

---

## 快速开始

### 1. 通用离线体检、审计与锁文件（任意数据集可用，无需 Token）

<p align="center">
  <img alt="aistudio-guard 离线终端演示：check、stats、audit 与 SHA-256 锁文件校验" src="https://raw.githubusercontent.com/YOIMIYA66/aistudio-dataset-guard/main/docs/assets/demo/cli-demo.gif" width="92%" />
</p>

```bash
# 深度预检 JSONL / CSV / Parquet 格式健康、本地 LFS 指针与 .gitattributes 风险
aistudio-guard check ./processed --deep --format table

# 一键体检（SFT Schema + 隐私/密钥 + 跨切分防泄漏），支持导出 SARIF / HTML 报告
aistudio-guard audit ./processed --schema openai-chat --check-leakage

# 为任意本地数据集生成 SHA-256 锁文件，随时核验目录是否被意外修改或缺失文件
aistudio-guard lock ./processed --output dataset.lock.json
aistudio-guard lock ./processed --verify dataset.lock.json
```

> [!NOTE]
> 检查报错时请先修复数据；`upload` 和 `sync --apply` 只执行写前安全预检，**不会**自动执行 `check --deep`。

### 2. 飞桨 AI Studio 受保护上传与增量同步（可选远端发布）

```bash
# 可选：为 AI Studio 仓库初始化 .aistudio-guard.toml 与 .guardignore（将 Owner/my-dataset 换成已有仓库 ID）
aistudio-guard init ./processed --repo-id Owner/my-dataset

# 受保护上传：跳过未变更文件 + SQLite WAL 断点续传 + 上传后严格 SHA 校验 + 摘要回执
aistudio-guard upload ./processed \
  --skip-unchanged --state-file .upload-state.sqlite3 --resume \
  --verify --receipt upload-receipt.json

# 增量同步计划：先预览 ADD / UPDATE / SKIP / REMOTE_ONLY，确认后再 --apply
aistudio-guard sync ./processed --format table
aistudio-guard sync ./processed --apply --verify --receipt sync-receipt.json
```

### 3. 远端完整性校验、锁文件漂移核验与原子拉取

```bash
# 独立核验远端文件字节数、非 LFS 指针正文与精确 Git blob SHA
aistudio-guard verify ./processed --cache-file .digest-cache.sqlite3

# 生成双哈希锁文件，并支持本地校验或 --remote 零下载远端漂移核验
aistudio-guard lock ./processed --output dataset.lock.json
aistudio-guard lock --verify dataset.lock.json --remote

# 并发增量拉取（拦截 LFS 指针 + 逐文件 SHA 校验后原子落盘）与远端浏览
aistudio-guard pull ./local_copy --repo-id Owner/my-dataset --workers 8
aistudio-guard ls --repo-id Owner/my-dataset --prefix data/ --format table
```

> [!TIP]
> **机器可读契约**：任意子命令加 `--json` 后，`stdout` 仅输出一份合法 JSON 文档，日志全部走 `stderr`，且 Access Token 全通道强制脱敏。

---

## 真实 AI Studio 线上实测基准

实测于真实飞桨 AI Studio 数据集仓库（Python 3.11 / Windows，默认 `--upload-workers 1` + `--workers 8`，启用 `--verify` 与 SQLite WAL 状态 / 摘要缓存；`pytest -m live` 全通过）：

| 实测场景 | 数据规模 | 真实耗时 | 关键表现 |
| :--- | :--- | :---: | :--- |
| **首次受保护上传 + 严格校验**（`upload --verify`） | 50 文件 × ~8 KiB（5 子目录） | **138.47 s** | 批量树索引省去 50 次预检请求；SQLite 状态库 36 KB |
| **零变更续传**（`--skip-unchanged --resume`） | 同上 50 文件 | **3.66 s** | 0 文件重传，相对冷上传提速 **37.8×** |
| **增量差量同步**（`sync --apply --verify`） | 改 5 + 增 5（跳过 45） | **42.86 s** | 仅提交并校验 10 个变更文件，提速 **3.2×** |
| **零下载远端锁校验**（`lock --verify --remote`） | 55 个远端文件 | **3.83 s** | 免下载正文核验全部 Git blob SHA |
| **大分片上传 + 流式溢出**（`upload --verify`） | 10 × 2 MiB（20 MiB） | **56.66 s** | 16 MiB 内存上限自动生效，大文件按需流式读取 |
| **8 并发原子拉取校验**（`pull --workers 8`） | 10 × 2 MiB（20 MiB） | **11.60 s** | **1.72 MiB/s**，全部拦截 LFS 指针并校验 SHA 后落盘 |

> [!NOTE]
> AI Studio 底层 Gitea Contents API 在同一分支并发写入时容易触发服务端分支锁争用（HTTP 500）。生产环境建议保持默认的 **`--upload-workers 1`（串行提交）+ `--workers 8`（预检、校验、远端锁、拉取并发）**。

---

## Python SDK

完整支持 PEP 561 类型注解（内置 `py.typed`，通过 `mypy --strict`）：

```python
from aistudio_dataset_guard import GuardClient

# 自动读取当前或上级目录的 .aistudio-guard.toml
guard = GuardClient("Owner/my-dataset", branch="master", workers=8)

# 1. 本地预检与增量同步计划
findings = guard.check("./processed", deep=True, remote=False)
if any(f.severity == "error" for f in findings):
    raise SystemExit("数据检查未通过，请先处理错误")
plan = guard.plan_sync("./processed")

# 2. 受保护上传（SQLite WAL 断点续传 + 快照绑定摘要回执）
uploaded = guard.upload(
    "./processed",
    skip_unchanged=True,
    state_file=".upload-state.sqlite3",
    resume=True,
    receipt_path="receipt.json",
)

# 3. 独立验真与零下载远端锁校验
guard.verify("./processed", cache_file=".digest-cache.sqlite3")
guard.write_lock("./processed", "dataset.lock.json", force=True)
drifts = guard.verify_remote_lock("dataset.lock.json")
```

---

## 项目配置与 CI / `pre-commit`

在数据集根目录放置 `.aistudio-guard.toml`（或写入 `pyproject.toml` 的 `[tool.aistudio-guard]`）与 `.guardignore`，即可自动继承默认参数与排除规则：

```toml
repo_id = "Owner/my-dataset"
branch = "master"
workers = 8
verify = true
skip_unchanged = true
ignore = ["*.tmp", ".DS_Store", "__pycache__/"]
```

在 `.pre-commit-config.yaml` 中加入以下 Hook，可在提交前自动拦截 LFS 指针残留与坏文件：

```yaml
repos:
  - repo: https://github.com/YOIMIYA66/aistudio-dataset-guard
    rev: v1.6.6
    hooks:
      - id: aistudio-guard-check
```

如需在 Pull Request 中自动运行数据集审计、上传 SARIF 报告与发表 Sticky PR 评论，请直接使用官方 [GitHub Marketplace Action](https://github.com/marketplace/actions/ai-studio-dataset-guard)（配置详见 [docs/github-action.md](https://github.com/YOIMIYA66/aistudio-dataset-guard/blob/main/docs/github-action.md)）。

---

## 核心保障

| # | 机制 | 行为边界 |
| :-: | :--- | :--- |
| 1 | **上传前预检** | 写入前检查目标冲突与远端 SHA，拦截本地 LFS 指针与误传 `.gitattributes` |
| 2 | **Git LFS 两阶段防护** | 修改远端 `.gitattributes` 必须经预览与 SHA-256 manifest 授权，写失败自动回滚 |
| 3 | **TOCTOU 本地快照保护** | 绑定源文件身份（`dev/ino/size/mtime/ctime`），上传中途文件被改立即以退出码 `30` 中止 |
| 4 | **上传后严格校验** | 启用 `--verify` 时逐文件核对字节数、`is_lfs=False`、非指针正文与精确 Git blob SHA，失败项自动移出续传完成列表 |
| 5 | **Manifest 授权清理** | `clean` 仅删除 SHA-256 manifest 明确列出的 `path + sha`，越权一律以退出码 `40` 拒绝 |
| 6 | **并发韧性与可审计输出** | 连接池复用、429 限流退避、原子文件写入、单文档 `--json` 契约与全通道 Token 脱敏 |

---

## 更多参考（按需展开）

<details>
<summary><strong>完整命令矩阵（核心命令 & 可选数据准备 / 高级检查命令）</strong></summary>

### 核心主线命令（推荐日常使用）

| 子命令 | 说明 | 写远端 |
| --- | --- | :---: |
| `check <path>` | 上传前只读预检（LFS 指针、`.gitattributes` 风险、基础格式；支持 `--deep`、`--check-media`） | 否 |
| `upload <path>` | 预检 → TOCTOU 快照 → 上传 → 可选 `--verify` 精确 SHA 校验，支持 `--skip-unchanged`、`--resume`、`--receipt` | 是 |
| `sync <dir>` | 对比本地与远端 Git blob SHA，输出 `ADD / UPDATE / SKIP / REMOTE_ONLY` 计划 | 仅 `--apply` |
| `verify <path>` | 独立核验远端字节数、`is_lfs=False`、非指针正文与精确 Git blob SHA | 否 |
| `pull <dest>` | 并发增量拉取远端数据集，强制拦截 LFS 指针并逐文件 SHA 校验后原子落盘 | 否（写本地） |
| `lock <dir>` | 流式双哈希生成 / 校验 `dataset.lock.json`（支持 `--remote` 零下载远端漂移校验） | 否 |
| `ls` / `diff` | 免下载列出远端文件与 SHA；对比任意两个目录或锁文件快照的增删改 | 否 |
| `clean` | 按 SHA-256 Manifest 预览、校验并 `--apply` 删除远端文件 | 仅 `--apply` |
| `init` / `doctor` / `init-card` / `completion` | 生成配置模板、环境连通性自检、流式生成 Dataset Card 与 Shell 补全脚本 | 否 |

### 可选进阶与本地数据准备命令（稳定维护）

| 子命令 | 说明 |
| --- | --- |
| `scan <path>` | 流式密钥与 PII 隐私扫描，支持 `--redact --apply` 原子脱敏 |
| `fix <path>` / `split <file>` | 原子修复 UTF-8 BOM / CRLF / JSONL 重复行；流式分片超大 JSONL / CSV / TSV |
| `audit <path>` / `pipeline <dir>` | 生成 HTML / SARIF 报告与声明式本地准备流水线（支持可选跨切分泄露、隐私与质量检查） |
| `stats` / `filter` / `convert` / `sample` | 数据集画像统计、JSONL 过滤、常见训练格式互转与确定性抽样切分 |

</details>

<details>
<summary><strong>HTML 报告与 GitHub Action PR 评论真实预览</strong></summary>

<p align="center">
  <img alt="aistudio-guard audit --html 自包含报告" src="https://raw.githubusercontent.com/YOIMIYA66/aistudio-dataset-guard/main/docs/assets/screenshots/audit-html-report.png" width="96%" />
</p>
<p align="center">
  <img alt="GitHub Action Sticky PR 评论" src="https://raw.githubusercontent.com/YOIMIYA66/aistudio-dataset-guard/main/docs/assets/screenshots/pr-sticky-comment.png" width="96%" />
</p>

</details>

<details>
<summary><strong>系统架构图与模块分层</strong></summary>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/YOIMIYA66/aistudio-dataset-guard/main/docs/assets/diagrams/system-architecture-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/YOIMIYA66/aistudio-dataset-guard/main/docs/assets/diagrams/system-architecture-light.svg" />
    <img alt="AI Studio Dataset Guard 系统架构与安全边界" src="https://raw.githubusercontent.com/YOIMIYA66/aistudio-dataset-guard/main/docs/assets/diagrams/system-architecture-light.svg" width="100%" />
  </picture>
</p>

完整模块契约与 `--json` Schema 请参阅 [docs/architecture.md](https://github.com/YOIMIYA66/aistudio-dataset-guard/blob/main/docs/architecture.md)。

</details>

<details>
<summary><strong>确定性退出码表、旧版单脚本兼容与本地开发</strong></summary>

| 退出码 | 含义 |
| :---: | --- |
| `0` | 全部通过 |
| `1` | 远端 API 或本地 IO 失败 |
| `2` | 参数、仓库标识或环境配置错误 |
| `10` | 预检拦截（LFS 风险、目标冲突、质检未过、需要授权确认） |
| `20` | 上传后远端校验或锁文件校验失败 |
| `30` | 本地快照漂移（上传期间源文件被改动） |
| `40` | Manifest SHA-256 授权校验失败 |

旧版单脚本入口 `scripts/upload_real_files.py` 及其 TAB 输出协议保持 100% 向后兼容。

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

## 维护状态与开源协议

当前项目核心能力已稳定完备并进入**稳定维护期**：不再主动扩展新子命令或重型分析功能，欢迎通过 [GitHub Issues](https://github.com/YOIMIYA66/aistudio-dataset-guard/issues) 反馈真实使用中的 Bug 或兼容性问题。

采用 [MIT License](https://github.com/YOIMIYA66/aistudio-dataset-guard/blob/main/LICENSE) 开源。
