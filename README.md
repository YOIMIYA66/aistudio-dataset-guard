# AI Studio Dataset Guard

**中文** | [English](README_EN.md)

[![Codex Skill](https://raw.githubusercontent.com/YOIMIYA66/aistudio-dataset-guard/main/docs/assets/badges/codex-skill.svg)](https://github.com/YOIMIYA66/aistudio-dataset-guard/blob/main/SKILL.md)
[![Baidu AI Studio](https://raw.githubusercontent.com/YOIMIYA66/aistudio-dataset-guard/main/docs/assets/badges/platform-baidu-ai-studio.svg)](#快速开始)
[![Verified Real Files](https://raw.githubusercontent.com/YOIMIYA66/aistudio-dataset-guard/main/docs/assets/badges/guard-no-lfs-pointer-sha-256-manifest.svg)](#六项安全能力)

**给飞桨 AI Studio / 星河社区数据集仓库用的"安全上传守卫"：上传前预检、深度数据体检、Git LFS 防护、增量同步、加密锁文件与回执、远端浏览、Dataset Card 生成与 Python SDK。**

`aistudio-sdk` 解决"怎么上传"，本项目解决"**绝不静默上传坏文件或 LFS Pointer，绝不无授权删除远端数据，大目录也能并发预检、按规则过滤、断点续传并生成可复现加密锁文件**"。

## 为什么不是官方 `aistudio-sdk`

| 能力 | `aistudio-sdk` | `aistudio-dataset-guard` |
| :--- | :---: | :---: |
| 基础数据集上传 | ✅ | ✅ |
| Git LFS 规则检测与受控修改（含失败回滚） | ❌ | ✅ |
| 深度数据体检（`check --deep`：空文件/UTF-8/JSONL 断行/大文件） | ❌ | ✅ |
| 增量同步与断点续传（`--skip-unchanged` / `sync` 计划） | ❌ | ✅ |
| 项目级配置（`.aistudio-guard.toml`）与 `.guardignore` 过滤 | ❌ | ✅ |
| 可复现数据集锁文件（`lock`）与上传加密回执（`--receipt`） | ❌ | ✅ |
| 连接池复用、`Retry-After` 限流退避与并发预检/校验（`--workers`） | ❌ | ✅ |
| 本地快照防 TOCTOU + Manifest SHA-256 授权清理 + Python SDK | ❌ | ✅ |

## 安装

```bash
pipx install aistudio-dataset-guard      # 推荐：隔离环境
# 或
pip install aistudio-dataset-guard
```

安装后得到两个等价命令：`aistudio-dataset-guard`（主）与 `aistudio-guard`（短别名），也可以 `python -m aistudio_dataset_guard`。唯一运行依赖仍是 `requests`（零多余依赖）。

```powershell
# PowerShell
$env:AISTUDIO_ACCESS_TOKEN = "your_token_here"
```

```bash
# Bash / Zsh
export AISTUDIO_ACCESS_TOKEN="your_token_here"
```

## 项目级配置（免重复敲参数）

在数据集仓库根目录放一个 `.aistudio-guard.toml`（或写入 `pyproject.toml` 的 `[tool.aistudio-guard]`），之后所有命令都会自动继承默认配置：

```toml
repo_id = "Owner/my-dataset"
branch = "master"
workers = 8
verify = true
skip_unchanged = true
ignore = ["*.tmp", ".DS_Store", "__pycache__/"]
```

也支持在数据目录中放置 `.guardignore`（类似 `.gitignore` 语法）自动排除临时文件与缓存目录。

## 快速开始

```bash
# 0. 一键初始化 .aistudio-guard.toml 与 .guardignore
aistudio-guard init ./processed --repo-id <owner>/<dataset-repo>

# 1. 只读预检 + 深度数据体检（LFS Pointer/空文件/UTF-8/JSONL 断行/重复行/BOM-CRLF/CSV 列校验）
aistudio-guard check ./processed --deep --format table --sarif report.sarif --fail-on-warning
aistudio-guard stats ./processed --format markdown

# 2. 自动修复 BOM / CRLF / JSONL 空行与重复行，并对超大文件流式分片
aistudio-guard fix ./processed --dedupe-jsonl --apply
aistudio-guard split ./processed/big.jsonl --max-mb 40 --output-dir ./processed/shards

# 3. 受保护上传闭环（自动跳过未变更文件 + 断点续传状态 + 输出加密上传回执）
aistudio-guard upload ./processed --skip-unchanged --state-file .upload-state.json --resume --verify --receipt upload-receipt.json

# 3. Terraform 风格差异计划（先看 ADD / UPDATE / SKIP / REMOTE_ONLY，再 --apply）
aistudio-guard sync ./processed --format table
aistudio-guard sync ./processed --apply --verify --receipt sync-receipt.json

# 4. 远端文件浏览（无需下载）
aistudio-guard ls --prefix data/ --format table

# 5. 生成与校验可复现数据集锁文件（dataset.lock.json）
aistudio-guard lock ./processed --output dataset.lock.json
aistudio-guard lock ./processed --verify dataset.lock.json
aistudio-guard lock --verify dataset.lock.json --remote   # 零下载校验远端仓库

# 6. 一键生成带真实文件清单与样本 Schema 的 Dataset Card
aistudio-guard init-card ./processed --output ./processed/README.md

# 7. 环境与仓库自检 + Shell 自动补全
aistudio-guard doctor --repo-id <owner>/<dataset-repo>
aistudio-guard completion bash   # 也支持 zsh / powershell
```

任何子命令都可以加 `--json`：此时 **stdout 只有一份 JSON 文档**，进度与诊断全部走 stderr，且 Token 在所有通道强制脱敏。

## 子命令一览

| 子命令 | 作用 | 写远端 |
| --- | --- | :---: |
| `init [dir]` | 一键生成 `.aistudio-guard.toml` 与 `.guardignore` 模板 | 否 |
| `audit <path>` | 一站式 **0–100 发布就绪度评分**（深度体检 + 隐私扫描 + 画像），导出自包含 `--html` 交互报告与 `--sarif` | 否 |
| `pipeline <dir>` | 声明式一键串行执行 `fix,scan,check,stats,audit,lock,card`（支持 dry-run 与 fail-fast 门禁） | 否 |
| `check <path>` | 只读预检（LFS Pointer、`.gitattributes` 防护、远端冲突；`--deep` 深度体检） | 否 |
| `scan <path>` | 零依赖密钥与 PII 隐私扫描（API Key/Token/邮箱/手机号/身份证校验），支持 `--redact --apply` 与 `--sarif` | 否 |
| `stats <path>` | 零依赖 ML 数据集深度画像（记录数、重复率、CJK 感知 Token 估算、CSV 空值率，支持 `markdown`/`table`） | 否 |
| `fix <path>` | 一键修复 UTF-8 BOM、CRLF 换行、JSONL 空行及重复行（默认预览，加 `--apply` 生效） | 否 |
| `filter <file>` | 流式清洗 JSONL 语料（长度过滤、必需字段校验、忽略大小写/标点/空格的归一化近似去重、坏行隔离） | 否 |
| `split <file>` | 零依赖流式分片超大 `.jsonl`/`.csv`/`.tsv`（CSV/TSV 自动保留表头） | 否 |
| `convert <file>` | 零依赖格式互转（`CSV`/`TSV`/`JSONL`/`OpenAI chat`/`ShareGPT`） | 否 |
| `sample <file>` | 固定随机种子的确定性抽样与一键 `train`/`val` 划分 | 否 |
| `upload <path>` | 预检 → 快照 → 上传 → 校验，支持 `--skip-unchanged`、`--workers`、`--exclude`、`--receipt` | 是 |
| `sync <dir>` | 对比本地与远端 Git blob SHA，输出 `ADD/UPDATE/SKIP/REMOTE_ONLY` 计划；`--apply` 执行上传 | 仅 `--apply` |
| `pull <dest>` | 并发增量拉取远端数据集，强制拦截 LFS 指针并校验每个文件的 Git blob SHA | 否（写本地） |
| `diff <a> <b>` | 对比任意两个本地目录或 `dataset.lock.json` 版本快照及字节增量 | 否 |
| `ls` | 列出远端仓库文件与 Git blob SHA（支持 `--prefix` 与 `--format table`） | 否 |
| `verify <path>` | 并发审计远端大小、`is_lfs` 标记与 `.gitattributes` | 否 |
| `lock <dir>` | 生成或校验加密 `dataset.lock.json`（SHA-256 + Git blob SHA）检测本地漂移 | 否 |
| `clean` | 按 manifest 预览 / 校验 / `--apply` 删除（支持 `--prefix` 与 `--backslash`） | 仅 `--apply` |
| `init-card <dir>` | 扫描本地目录统计文件数、体积、行数与 Schema，生成标准 Dataset Card | 否 |
| `doctor` | 解释器、依赖、配置文件、Token、端点及可选 `--repo-id` 健康自检 | 否 |
| `completion` | 输出 `bash` / `zsh` / `powershell` 自动补全脚本 | 否 |

## 六项安全能力

1. **上传前预检**：目标已存在、目标是目录、远端 SHA 漂移、`.gitattributes` 不作为普通上传目标——全部在写入前拦截。
2. **Git LFS 防护**：检测 `.gitattributes` 中的 `filter=lfs` 规则（支持空格/Tab、大小写与目录前缀通配）；修改必须走“预览 → 人工确认 SHA 与 manifest digest → 确认执行”两阶段，写失败自动回滚原内容。
3. **上传后校验**：逐文件并发核对远端字节数、`is_lfs=False`、正文不是 LFS Pointer，并复查 `.gitattributes`。
4. **Manifest 授权清理**：删除只允许 manifest 中列出的 `path + sha`；digest 不符、仓库不符、越出授权前缀一律拒绝。
5. **本地快照保护**：上传前绑定文件身份（dev/ino/size/mtime/ctime），读取前后二次校验，中途被替换或变成符号链接立即中止。
6. **可审计输出**：人类可读 TAB / 表格、`--json` 机器契约、`dataset.lock.json` 加密回执，Token 在所有通道强制脱敏。

## Python SDK

```python
from aistudio_dataset_guard import GuardClient

# 自动读取当前目录或上级目录的 .aistudio-guard.toml
guard = GuardClient("Owner/my-dataset", branch="master", workers=4)

# 1. 本地深度体检 & 远端文件列表
findings = guard.check("./processed", deep=True, remote=False)
remote_files = guard.ls(prefix="data/")

# 2. 增量同步计划与受保护上传（自动生成回执）
plan = guard.plan_sync("./processed")
uploaded = guard.upload("./processed", skip_unchanged=True, receipt_path="receipt.json")

# 3. 锁文件生成与漂移校验
guard.write_lock("./processed", "dataset.lock.json", force=True)
drifts = guard.verify_lock("./processed", "dataset.lock.json")
```

## 退出码

| 退出码 | 含义 |
| :---: | --- |
| `0` | 全部通过 |
| `1` | 远端 API 或本地 IO 失败 |
| `2` | 参数、仓库标识或环境配置错误 |
| `10` | 预检拦截（LFS 风险、目标冲突、需要授权确认） |
| `20` | 上传后远端校验或锁文件校验失败 |
| `30` | 本地快照漂移（上传期间源文件被改动） |
| `40` | Manifest SHA-256 授权校验失败 |

## 旧版兼容

0.1.0 之前的单脚本用法完全保留：所有旧 flag 与 TAB 输出协议不变，`scripts/upload_real_files.py` 现在是转发到同一 CLI 的薄壳。

## License

MIT

## `pre-commit` Hook 集成

在数据集仓库的 `.pre-commit-config.yaml` 中加入以下配置，即可在 `git commit` 前自动拦截 LFS 指针残留与坏数据：

```yaml
repos:
  - repo: https://github.com/YOIMIYA66/aistudio-dataset-guard
    rev: v1.0.0rc2
    hooks:
      - id: aistudio-guard-check
```
