# 更新日志 (Changelog)

> 本仓库所有版本更新日志与 GitHub Release 说明统一使用**简体中文**编写，并由 `.github/workflows/publish.yml` 与 CI 测试强制校验。

## 1.6.6

定位清晰化与锁文件校验加固版本：在保持包名、CLI 与 SDK 完全向后兼容的前提下，升级中英文 `README` 与 PyPI 元数据，明确区分「平台无关的离线数据集体检、隐私/防泄漏审计、SHA-256 锁文件与 GitHub Action」与「飞桨 AI Studio 受保护远端发布引擎」两层能力，并将 `main` 分支已合入的锁文件字段校验加固同步发布至 PyPI。

### 修复

- 加固 `receipt.py` 锁文件元数据校验：`_validate_lock_entries()` 现严格拒绝显式 `"fileCount": null` 及非法 `files[i].size`（`null`、字符串、浮点数、布尔值或负数），统一抛出 `ManifestAuthError`（退出码 `40`）并确保 `--json` 输出结构化 JSON 错误；`verify_against_lock()` 移除 `int()` 强转，消除浮点截断误放行问题（PR #32）。
- 修正 `1.6.5` 更新日志中误提及的不存在参数 `--no-verify`（PR #32）。

### 变更

- 升级 `README.md`、`README_EN.md` 与 `pyproject.toml`（`description` / `keywords`）项目定位，帮助不限于飞桨 AI Studio 的用户清晰识别本工具可直接离线用于任意本地 / Hugging Face / ModelScope / Kaggle 数据集的检查、脱敏、防泄漏审计、锁文件与 PR 质量门禁。
- 更新 `pre-commit` 与 GitHub Action 示例版本至 `v1.6.6`，保持零破坏性变更、零新增 CLI 参数与零新增运行时依赖（739 项离线测试全绿，覆盖率 92.33%）。

## 1.6.5

稳定维护封箱版本：修复 `sync --apply` 未继承项目配置 `verify = true`、增强锁文件异常记录（重复路径、`fileCount` 不一致及畸形元数据）拦截，并将本地工具配置文件 `.aistudio-guard.toml` 加入 `init` 默认忽略模板。本版本将 `main`、PyPI、GitHub Release 与浮动标签 `v1` 完全对齐，正式进入被动维护期。

### 修复

- 修复 `sync --apply` 未继承 `.aistudio-guard.toml` 中 `verify = true` 配置的问题：`--verify` 默认改为 `None` 并与 `upload` 共享配置继承逻辑，确保开启默认自动校验时增量同步同样执行远端完整性验证，同时保留 `--verify` 显式启用（PR #30）。
- 增强 `receipt.py` 锁文件解析与校验（覆盖 `load_receipt()`、`verify_against_lock()` 与 `verify_remote_against_lock()`）：严格拒绝重复文件路径（含 `./` 与反斜杠归一化等价路径）、`fileCount` 数量不一致或非法类型、`schemaVersion` 布尔/无效值及畸形条目，统一抛出 `ManifestAuthError`（退出码 `40`），避免损坏或被篡改的锁文件误判通过（PR #30）。

### 变更

- 在 `init` 生成的默认 `.guardignore` 模板中加入 `.aistudio-guard.toml`，避免新项目默认将本地工具配置文件误上传至远端数据集仓库；已有项目保持不变，无需迁移（PR #30）。
- 更新 `pre-commit` 与 GitHub Action 示例版本至 `v1.6.5`，无新增功能与运行时依赖（737 项离线测试全绿，覆盖率 92.32%）。

## 1.6.4

稳定维护封箱版本：补齐外部多模态评测集的独立媒体路径映射与嵌套标注目录回退解析，并同步精修后的中英文 `README` 至 PyPI 包页面。本版本与 `main` 完全对齐，此后项目正式进入被动维护期。

### 修复

- 修复 `leakage.detect_split_leakage()` 在多模态模式下训练集与外部 `--benchmark` 目录共用 `file_map` 导致同相对路径图片（如 `images/x.gif`）互相遮蔽的问题，改为按各自根目录独立索引（PR #27）。
- 修复外部评测集嵌套子目录标注文件（如 `annotations/eval.jsonl`）引用根目录相对媒体路径（如 `images/x.gif`）时回退查找仅检查标注同级目录导致漏检的问题，现依次在根目录与同级目录内安全解析并保留越界与符号链接拦截（PR #28）。

### 变更

- 收紧并美化 `README.md` 与 `README_EN.md`（同步至 PyPI 发行包）：明确区分 `check --deep` 与 `upload --verify` 的行为边界、补充 Python SDK 报错阻断与 `ls --repo-id` 示例、整理核心能力与安全保障表格并明确声明进入稳定维护期。
- 更新 `pre-commit` 与 GitHub Action 示例版本至 `v1.6.4`，无新增功能与运行时依赖（731 项离线测试全绿，覆盖率 92.24%）。

## 1.6.3

稳定收尾与功能冻结版本：修复多模态数据集开启 `--check-media` 与 `--check-leakage` 时“同问答文本、不同图片”被误判为精确跨切分泄露的缺陷，并将文档定位收敛回「轻量、可靠、可复现的 AI Studio 数据集检查、上传、同步与完整性验证工具」。本版本发布后项目进入功能冻结与稳定维护期。

### 修复

- 修复 `leakage.detect_split_leakage()` 在多模态数据集上仅按文本判重导致“不同图片 + 相同问答/标签”被误判为阻断性 `split_leakage` 的问题：启用 `check_media=True`（或显式传入 `multimodal_aware=True`）时，自动将本地引用媒体文件的流式 SHA-256 绑定至样本身份，并在 `simhash64()` 中通过确定性 64-bit 媒体掩码异或隔离不同图片的近似指纹；同文不同图改为仅输出非阻断 `text_template_overlap` 警告，而不同文件名但字节完全相同的图片仍准确阻断。
- 在多模态媒体哈希计算路径中统一接入 `open_bound_file()` TOCTOU 绑定读取，并拒绝符号链接与目录越界引用。
- 在 `inspector.py`、`pipeline.py` 与 `GuardClient.detect_leakage()` 中贯通 `multimodal_aware` 行为，并新增 `tests/test_wave41_v163_leakage_media_aware.py` 覆盖长文本近似泄露、CLI/SDK/Pipeline 端到端与多模态验收场景。

### 变更

- 精简 `README.md` 与 `README_EN.md`，聚焦「检查、上传、同步、校验」四条核心主线，将低频预处理与进阶实验性检查项折叠至次级参考区，降低普通用户的上手与阅读成本。
- 更新 `pre-commit` 与 GitHub Action 示例版本引用至 `v1.6.3`，无新增 CLI 子命令、无新增 Action 输入项、保持零额外核心运行时依赖（仅依赖 `requests`）。

## 1.6.2

校验可信度、报告一致性与 GitHub Marketplace 安装修复版本：全面收口外部深度复审定位的全部 8 项正确性与一致性缺陷（独立 `verify` 强制比对 Git blob SHA、空/损坏 `--benchmark` 显式阻断、`--exclude` 贯通流式数据卡与 SDK 流水线、统一审计最终 `ready` 判定、修复 `action.yml` 固定版本叠加 Parquet 的 pip 安装语法、修正泄露率分子分母口径、消除 `pipeline check,audit` 重复扫描并补齐 `pipeline --baseline-report`），并新增 4 组完整回归与验收测试套件。

### 新增

- 在 `inspector.py` 新增 `compute_expected_file_digests()` 流式摘要计算与本地缓存复用函数，`verify` CLI 与 `GuardClient.verify()` 同步支持 `--cache-file` / `cache_file` 参数。
- 在 `leakage.py` 新增 `benchmark["status"]`（`clean` / `contaminated` / `incomplete`）、`filesFound` / `filesParsed` / `filesSkipped` 及 `benchmark_incomplete`（`error`）、`benchmark_partial_skip`（`warning`）规则，显式区分未完成评测比对与真实零污染。
- 在泄露报告中新增 `affectedEvalRecords`、`totalEvalRecords`、`uniqueLeakedEvalRecords`、`uniqueEvalRecords` 与 `uniqueEvalLeakageRatio` 字段，保证评估集重复泄露行与跨切分对去重后的口径一致。
- 为 `pipeline` CLI 与 `GuardClient.run_pipeline()` 补齐 `--min-score`、`--baseline-report` 与 `--max-score-drop` 参数，对齐文档与回归门禁行为。

### 修复

- 修复独立 `verify`（`_cli_remote.py` 与 `sdk.py`）未向 `inspector.verify_files()` 传递 `expected_shas` 导致“同大小、不同内容”远端文件漏检及缺失远端 SHA 静默放行的问题，失败时统一返回退出码 `20`。
- 修复显式传入空文件、空目录或全部不可解析的 `--benchmark` 时仍得 `100` 分与 `ready=true` 的问题，现统一阻断并返回退出码 `10`。
- 修复 `--exclude` 与 `.guardignore` 未传递至 `generate_dataset_card()` 及 SDK `run_pipeline()` 刷新步骤导致排除文件及其样本渗漏进 `README.md` 与锁文件失配的问题，并将数据卡行数/样本提取改为 O(1) 内存流式逐行读取（支持 `.jsonl`、`.jsonl.gz`、`.csv`、`.tsv`）。
- 修复 `audit` 因 `--min-score` 或 `--baseline-report` 失败（退出码 `10`）时，JSON、HTML 报告、Sticky PR 评论与 Action 输出仍显示 `ready=true` / `READY FOR UPLOAD` / `READY` 的不一致问题；现在全部出口统一消费 `compute_readiness_audit()` 计算的最终 `ready` 与 `blockingReasons`。
- 修复 `action.yml` 同时传入 `package-version` 与 `parquet: 'true'` 时拼出非法 `aistudio-dataset-guard==<ver>[parquet]` 导致 `pip install` 失败的缺陷，修正为 `aistudio-dataset-guard[parquet]==<ver>` 并在测试中覆盖全部 6 种安装组合。
- 修复 `pipeline --steps check,audit` 开启近似泄露与质量探针时重复执行两次 `detect_split_leakage()` 与 `analyze_dataset_quality()` 的性能开销，改为单次计算并跨阶段复用缓存。

## 1.6.1

GitHub Marketplace 上架前工程硬化与文档冻结版本：将 90 KB 单体 `cli.py` 无损拆分为薄入口与 5 个高内聚内部命令子模块；把全部 CI 工作流与官方复合 Action 升级至 Node 24 最新稳定大版本并补齐 `v1.6` 新输入自检；在 CI 中新增 `88%` 测试覆盖率红线门禁；并使用 Archify 刷新系统架构图与受保护发布流程图以完整覆盖 `v1.4`–`v1.6` 全部核心能力。保持零额外核心运行时依赖（仅依赖 `requests`），通过 `mypy --strict`（39 个模块）、`ruff` 与 641 项跨平台离线测试验证（总覆盖率 92%）。

### 新增

- 在 `.github/workflows/ci.yml` 中引入 `pytest-cov` 覆盖率红线门禁（`--cov-fail-under=88`），并新增 `tests/test_wave36_v161_freeze_hardening.py` 锁定薄入口 CLI 结构、Node 24 Action 版本、覆盖率门禁与架构图资源完整性。
- 扩展 CI 中的官方 Action 端到端自检（`action-dogfood`），实测验证 `check-leakage`、`near-leakage`、`benchmark` 与 `check-quality` 输入及 PR 评审评论中的跨切分/评测集泄露与质量探针摘要输出。

### 变更

- 将 `src/aistudio_dataset_guard/cli.py`（原 2,166 行）拆分为薄门面 `cli.py`（170 行）与 `_cli_common.py`、`_cli_legacy.py`、`_cli_remote.py`、`_cli_audit.py`、`_cli_prep.py` 五个内部子模块，对外 100% 保留 `aistudio_dataset_guard.cli:main` 及全部兼容导出与旧版单脚本入口。
- 将 `action.yml`、`.github/workflows/ci.yml`、`.github/workflows/publish.yml` 与 `docs/github-action.md` 中的官方 Action 全面升级至 Node 24 稳定版本（`actions/checkout@v7`、`actions/setup-python@v7`、`actions/upload-artifact@v7`、`actions/download-artifact@v8`、`github/codeql-action/upload-sarif@v4`），消除 GitHub Runner 的 Node 20 弃用警告。
- 使用 Archify 刷新 `docs/assets/diagrams/` 中的亮/暗双主题系统架构图与受保护发布流程图，同步更新 `README.md`、`README_EN.md` 与 `docs/architecture.md`（39 个模块）。

## 1.6.0

LLM 数据防投毒、近似泄露/评测集污染检测与大语料 `.jsonl.gz` 清洗闭环版本：新增零依赖 64-bit SimHash + 分段 LSH 近似泄露检测、本地评测集污染拦截、超大语料自动 SQLite 磁盘溢出保护、BiDi Trojan Source/零宽字符隐形投毒拦截与原子清理、流式语料质量退化探针，以及 `convert`/`sample`/`filter`/`split`/`fix` 全链路 `.jsonl.gz` 读写支持。保持零额外核心运行时依赖（仅依赖 `requests`），通过 `mypy --strict`（34 个模块）、`ruff` 与 638 项跨平台离线测试验证。

### 新增

- 零依赖近似泄露检测、评测集污染检测与 SQLite 磁盘溢出保护（`leakage.py`，CLI `--near-leakage` / `--near-threshold` / `--benchmark`，公开 API `simhash64()`、`hamming_distance64()`、`collect_benchmark_files()`）：
  - 基于确定性 `blake2b` 的 64-bit SimHash 与分段 LSH（兼容中英文混合语料），可检出改词与模板微调后的跨切分近似泄露，且与精确/归一化命中不重复计数；
  - 支持对本地评测集文件或目录执行污染比对并输出 `benchmark_contamination` 阻断错误（无显式 `train` 切分时自动回退对比全量训练文件）；
  - 当单切分记录数超过 `max_memory_records`（默认 200,000）时自动无缝溢出至临时 SQLite 磁盘索引并在 `finally` 中安全关闭与清理，防止百万行级语料 OOM。
- 隐形文本投毒检测与原子清理（`security.py`）：新增 `poison_bidi_override`（`error`，覆盖 `U+202A`–`U+202E` / `U+2066`–`U+2069` / `U+061C` / `U+200E` / `U+200F`）与 `poison_zero_width`（`warning`，覆盖 `U+200B`/`U+200C`/`U+2060`/嵌入式 `U+FEFF` 与非 Emoji ZWJ 注入），日志采用安全十六进制码位预览不泄露隐形控制符，支持 `scan --redact --apply` 一键剥离并保留合法文件头 UTF-8 BOM 与 Emoji ZWJ 序列。
- 流式语料质量退化探针模块（`quality.py`，CLI `--check-quality` / SDK `GuardClient.analyze_quality()` / 公开 API `analyze_dataset_quality()`、`quality_to_findings()`）：支持 `.jsonl`、`.jsonl.gz`、`.json`、`.csv`、`.tsv` 与可选 `.parquet`，单遍检测超长 OOM 样本（`quality_extreme_length`）、空/极短回答（`quality_empty_response`）、中英文模板拒答漂移（`quality_refusal_drift`）、DPO `chosen`/`rejected` 长度偏置（`quality_dpo_length_bias`）与提示词模板坍塌（`quality_prompt_collapse`）。
- `.jsonl.gz` 清洗与转换全链路读写闭环（`transform.py`、`sanitizer.py`）：`convert`、`sample`、`filter`、`split` 与 `fix` 全面支持 `.jsonl.gz` 流式读写，统一强制 TOCTOU 快照绑定、512 MiB 解压炸弹上限、损坏流清晰 `UsageError` 报错与确定性 `mtime=0` 同目录原子落盘。

### 变更

- 在 `inspector.py`、`pipeline.py`、`sdk.py`、`cli.py`、`ci_comment.py` 与 `action.yml` 中全面打通 `--near-leakage`、`--near-threshold`、`--benchmark` 与 `--check-quality` 参数；官方 GitHub Marketplace Action 同步新增 `near-leakage`、`benchmark`、`check-quality` 输入并在 PR 评审评论中展示跨切分/评测集泄露与质量探针摘要。

## 1.5.0

数据防泄露、压缩归档与增量回归门禁升级版本：新增零依赖 train/val/test 跨切分数据泄露检测、`.jsonl.gz` 与 WebDataset `.tar`/`.tar.gz`/`.tgz` 流式安全体检、DPO 偏好对与 OpenAI Tools Schema 校验，以及面向 CI 的增量审计基线回归门禁。保持零额外核心运行时依赖（仅依赖 `requests`），通过 `mypy --strict`（33 个模块）、`ruff` 与 559 项跨平台离线测试验证（含 Python 3.13、`parquet-extra` 与官方 Action 自检）。

### 新增

- 零依赖跨切分数据泄露检测模块（`leakage.py`，CLI `--check-leakage` / SDK `check_leakage=True` / 公开 API `detect_split_leakage()`）：自动按文件名与目录层级识别 `train`/`val`/`test` 切分，通过 TOCTOU 安全流式读取执行精确与 NFKC/大小写/标点归一化比对，覆盖 `.jsonl`、`.jsonl.gz`、`.json`、`.csv`、`.tsv` 及可选 `.parquet`；对 `train_test` 泄露报 `error`，对 `train_val`/`val_test` 报 `warning`，且泄露样本预览强制脱敏。
- 零依赖压缩数据与 WebDataset 流式体检模块（`archives.py`）：基于标准库 `gzip` 与流式 `tarfile("r|*")` 支持 `.jsonl.gz` 及 WebDataset `.tar`/`.tar.gz`/`.tgz` 的体检、画像（`webdatasetSamples`）与密钥/PII 扫描；内置 512 MiB 解压炸弹上限、100,000 成员上限、路径穿越/符号链接/设备节点拦截、成员级 LFS 指针与 11 类媒体魔数头校验及不完整样本告警。
- 新增 `dpo` 偏好对齐 Schema（`prompt`/`chosen`/`rejected`，含 `dpo_identical_pair` 告警）与 `openai-tools` 函数调用 Schema（`tools` 定义、`tool_calls` JSON 参数、`tool_call_id` 闭环引用及 `auto` 自动识别），并支持直接流式校验 `.jsonl.gz` 数据文件。
- 增量审计质量回归门禁模块（`regression.py`，公开 API `load_audit_report()`、`compare_audit_reports()`）：CLI `audit` 与 `pipeline` 新增 `--baseline-report` 和 `--max-score-drop`，支持按多集合指纹精确识别新增/消除的错误项并阻断分数回退；`ci_comment.py` 新增 `### Quality Regression Gate` PR 评审区块，官方 GitHub Action（`action.yml`）同步新增 `check-leakage`、`baseline-audit`、`max-score-drop` 输入参数。

### 变更

- 在 `pipeline.py`、`sdk.py`、`cli.py` 与 `__init__.py` 中打通单遍审计、流水线与 `GuardClient` 的 `check_leakage`、`baseline_report`、`max_score_drop` 及压缩格式画像能力，并将泄露摘要（`audit["leakage"]`）与回归结论（`audit["regression"]`）纳入结构化输出。
- 扩展 CI 矩阵（`.github/workflows/ci.yml`）覆盖 Python `3.13`（Ubuntu + Windows）、`parquet-extra` 与官方复合 Action 端到端自检（`action-dogfood`），并在 README 与 `pyproject.toml` 接入 GitHub Marketplace 徽章与直达链接。

### 修复

- 修复 `engine.py` `_upload_staged()` 在 `upload_workers > 1` 并发上传时按线程完成顺序返回结果导致的顺序非确定性问题，确保返回顺序严格对齐输入文件列表。

## 1.4.2

品牌图标与 GitHub Marketplace 合规修复补丁版本：新增矢量项目 Logo 并接入中英文 README，修复 `action.yml` 描述长度超出 GitHub Marketplace 125 字符限制的问题并补齐 CI 长度门禁。

### 新增

- 新增矢量项目 Logo [docs/assets/icon.svg](https://github.com/YOIMIYA66/aistudio-dataset-guard/blob/main/docs/assets/icon.svg)（`128×128` 矢量圆角盾牌 + 堆叠数据集分片 + 校验徽章，在 `README.md` 与 `README_EN.md` 顶部以 `80×80` 居中展示，采用 PyPI 兼容直链）。
- 在 `tests/test_wave26_v140_github_action.py` 新增 GitHub Marketplace `action.yml` `description` `< 125` 字符硬校验与 Logo 文件存在性测试。

### 修复

- 精简 `action.yml` 顶层 `description` 至 117 字符（满足 GitHub Marketplace `< 125` 字符校验要求），彻底解除 Action 上架阻塞。

## 1.4.1

发布自动化与 GitHub Marketplace 上架就绪补丁版本：为官方复合 GitHub Action 补齐 Marketplace 元数据，升级全自动 PyPI + 简体中文 GitHub Release + 浮动 `v1` 主版本标签工作流，并建立全仓库简体中文发布说明的 CI/发版双门禁。

### 新增

- 为 `action.yml` 新增 `author` 与 GitHub Marketplace `branding`（`icon: shield`、`color: blue`），支持一键上架 GitHub Marketplace。
- 升级 `.github/workflows/publish.yml`：推入 `v*` 标签时自动校验 `pyproject.toml`/`__init__.py` 版本号一致及 `CHANGELOG.md` 简体中文规范，PyPI 发布成功后自动提取中文条目创建/更新 GitHub Release（附带 `dist/*` 构建产物）并同步浮动主版本标签 `v1`。
- 新增仓库级规范文件 `AGENTS.md` 与 PR 级 CI 测试门禁（`tests/test_wave26_v140_github_action.py`），永久固定 `CHANGELOG.md` 与 GitHub Release 的简体中文格式并防止模板注入。

### 变更

- 将 `CHANGELOG.md`（`1.0.0rc1` 至 `1.4.0`）与全部历史 GitHub Releases 统一为简体中文格式，确保单事实源与自动发版产物语言完全一致。

## 1.4.0

面向现代 LLM / 多模态数据集与 GitHub CI 生态的功能扩展版本：新增可选 `[parquet]` 扩展（`pyarrow`）、零依赖 SFT Schema 与多模态媒体引用完整性校验，以及官方复合 GitHub Action（支持 SARIF 代码扫描与可复用 PR 审计/变更评论）。保持零额外核心运行时依赖（仅依赖 `requests`），通过 `mypy --strict`（30 个模块）、`ruff` 与 389 项跨平台离线测试验证。

### 新增

- 可选 `aistudio-dataset-guard[parquet]` 扩展（`pyarrow>=14.0.0`），通过 `importlib` 动态加载（`parquet_io.py`），支持按 row-group/batch 流式执行 `.parquet` 深度体检（`check --deep`、`audit`）、画像统计（`stats` `parquetRows` 与 Token 估算）、敏感信息/PII 扫描（`scan`）以及有界内存原子格式转换（`convert --to parquet` 与 `.parquet` 输入）；未安装 `pyarrow` 时优雅降级并给出清晰安装提示。
- 零依赖 SFT/对话 Schema 校验（`validators.py`，`--schema openai-chat|sharegpt|alpaca|auto`），O(1) 内存流式扫描 JSONL 并支持单文件告警截断上限。
- 零依赖多模态媒体引用完整性检查（`--check-media`），覆盖顶层媒体字段与 OpenAI Vision `image_url.url` 本地相对路径，拦截路径穿越、缺失资源、Git LFS 指针、0 字节空文件以及 11 种主流图片/音频/视频格式的魔数头损坏。
- 为 CLI 的 `check`、`audit`、`pipeline` 新增 `--schema` 与 `--check-media` 参数，并在 Python SDK（`GuardClient.check()`、`audit()`、`run_pipeline()`）提供完全对等的 `schema=` 与 `check_media=` 参数。
- 官方复合 GitHub Action（`action.yml`）、零依赖 PR 评论与 Step Summary 渲染器（`python -m aistudio_dataset_guard.ci_comment`）以及完整使用指南（`docs/github-action.md`），采用防注入的纯 `env:` 参数传递，内置 SARIF Code Scanning 上传与吸顶式 PR 审计/变更对比评论。

## 1.3.0

零临时盘倍增窗口化暂存、NTFS/POSIX 系统调用去重、单遍流式就绪度审计、O(1) 内存流式 `sample`/`fix`，以及覆盖 `lock`、`diff`、`sync`、`upload` 的全局可验证 SQLite 摘要缓存（`--cache-file`）。通过 `mypy --strict`、`ruff` 与 305 项跨平台离线测试验证。

### 新增

- 独立可验证 SQLite 摘要缓存（CLI `--cache-file <path.sqlite3|.db>` 与 `GuardClient` `cache_file=` 参数），跨 `lock`（`--output`/`--verify`）、`diff`、`sync` 与 `upload` 复用，强制校验 `.sqlite3`/`.db` 后缀并禁止写入待上传数据集目录内。
- 结构化上传与同步遥测数据（`UploadBatchResult.telemetry`、`SyncApplyResult.telemetry`、CLI `--json` `data.telemetry`）以及 AIMD 限流计数统计（`AdaptiveConcurrencyController.stats()`）。

### 变更

- 将 `engine.py` 中的整批 `tempfile.SpooledTemporaryFile` 暂存替换为混合有界内存预暂存（`STAGE_MEMORY_BUDGET_BYTES = 16 MiB`）+ 前缀校验（`read_bound_prefix(1024)`）按需流式读取（受 AIMD 在途字节预算约束），消除大数据集上传时的临时盘空间倍增，同时完整保留所有写前 TOCTOU 与 LFS 指针安全门禁。
- 在 `snapshot.py` 中通过单次 `lstat` 的 `_is_link_or_reparse_stat()` 与递归 `os.scandir()` 合并 `iter_files()` 的 `lstat`/`resolve` 系统调用（Windows NTFS 上 `lstat` 调用减少 ~63%，3,000 文件模拟上传提速 ~6.2×）。
- 将 `pipeline.compute_readiness_audit()` 及连续只读 `run_local_pipeline()` 步骤融合为单遍流式多访问器扫描（JSONL 采用单次解码/单次哈希/单次 `json.loads` 快路径），与独立 `check`/`scan`/`stats` 保持精确等价。
- 重写 `transform.sample_dataset_file()`（两遍 O(1) 内容内存流式采样，保持相同随机种子确定性）与 `sanitizer.fix_dataset_files()`（流式体检 + 同目录临时文件原子替换），将 10 MiB JSONL 峰值内存降至 `< 1 MiB`（`0.82 MiB` / `0.04 MiB`）。

## 1.2.0

大规模性能与可扩展性升级版本：统一上传执行引擎、长连接 SQLite WAL 状态会话、O(1) 内存流式处理与 AIMD 自适应并发流控。通过 `mypy --strict`、`ruff` 与 269 项跨平台离线测试验证。

### 新增

- 统一快照绑定上传与同步执行引擎（`engine.py`），供 CLI 与 `GuardClient` 共用，削减 ~780 行重复编排逻辑。
- 长连接线程安全 SQLite WAL 上传状态会话（`receipt.open_upload_state_writer()`），支持无 sidecar 只读加载（`?mode=ro&immutable=1` / 崩溃恢复 `?mode=ro`）与数据集目录隔离保护（3,000 文件断点持久化较 JSON 提速 210×）。
- 远端目录树批量索引（`client.list_repo_tree_index()`）与 $O(D)$ 批量快路径，覆盖 `preflight_upload_targets`、`resolve_resumed_skips` 与 `verify_files`（保留单文件透明回退，并结合 `inspector.precompute_local_digests()` 实现并行单遍本地哈希复用）。
- 可验证本地 SQLite 摘要缓存（`receipt.LocalDigestCache` / `open_digest_cache()`），内嵌于 `.sqlite3`/`.db` 状态库中，严格核验 5 字段 `lstat` 身份 `(dev, ino, size, mtime_ns, ctime_ns)`（以 `TEXT` 存储以兼容无符号 64 位 NTFS/ReFS `st_ino`），拒接符号链接并防止 TOCTOU 缓存投毒。
- AIMD 自适应并发控制器（`client.AdaptiveConcurrencyController`，默认 `64 MiB` 在途字节预算），联动共享 `_RateLimitGate` 响应 HTTP 429 限流事件。

### 变更

- 将 `inspector.inspect_local_files(..., deep=True)` 与 `transform.convert_dataset_file()` 重写为纯 O(1) 内存流式实现（基于 `open_bound_file`，保留关闭前 `fstat`/`st_ctime_ns`/`samestat` 漂移检查、文件级 UTF-8 字节偏移、CSV UTF-8 优先与同目录临时文件原子提交；10 MiB JSONL 峰值内存 `< 0.1 MiB`）。
- 将 `README.md` 中的架构图链接更新为 PyPI 兼容的 `raw.githubusercontent.com` 地址，确保 GitHub 与 PyPI 均能稳定渲染 Archify 图表。

## 1.0.0

首个正式生产版本，已完成百度飞桨 AI Studio 真实数据集仓库端到端实测验证，并通过 `mypy --strict`、`ruff` 与 226+ 项跨平台离线测试门禁。

### 新增

- 可选零依赖 SQLite WAL 断点续传状态后端（`--state-file progress.sqlite3` / `.db`），针对大规模数据集提供 O(1) 单行提交（完整保留默认 JSON 后端）。
- `lfs.assert_not_local_lfs_pointer()` 写前批量拦截守卫，覆盖 CLI `upload`、CLI `sync --apply`、SDK `upload` 与 SDK `sync(apply=True)` 四条写入路径。
- `lfs.assert_no_blocking_lfs_rules()` 写前 `.gitattributes` LFS 规则预检，覆盖 CLI 与 SDK 的 `sync --apply`。
- `inspector.resolve_resumed_skips()` 断点续传远端 Git blob 一致性核验，避免远端缺失或漂移文件被静默跳过。
- Ubuntu 与 Windows 测试矩阵全面接入 `python -m mypy`（`strict = true`）CI 门禁。

### 变更

- 强化上传后校验（`verifier.verify_file` 与 `inspector.verify_files`），除大小、`is_lfs=False` 与非指针正文外强制核对精确远端 Git blob SHA；校验失败项自动从断点续传 `completed` 驱逐至 `failed`。
- 上传后 `--receipt` 生成（`receipt.build_receipt(..., precomputed=...)`）直接哈希实际发送的快照字节，不再于上传完成后二次读盘。
- 将 `snapshot.DEFAULT_LFS_EXTENSIONS` 扩展至包含 `.tsv` 与 `.txt`，对齐百度飞桨 AI Studio 默认 `.gitattributes` LFS 规则。
- 升级 `sample` 与 `split` 以完整保留 RFC-4180 多行引号 CSV/TSV 字段并在流式出错时清理残片；通过 `config.ensure_csv_field_size_limit()` 提升跨平台安全的 64 MiB `csv.field_size_limit`。
- 加固 `scan --redact --apply` 以保留原文件换行符并拒绝有损 UTF-8 重写；`init-card` 将未执行的校验项诚实标注为 `pending` 并对样本记录自动脱敏/截断。
- 将 `pull` 改造为临时文件暂存，仅检查前 1 KiB 拦截 LFS 指针，全部文件通过 SHA 校验后再原子提交。
- 调整 `pipeline` 默认执行顺序为先 `card` 后 `lock`，在 `card --apply` 后刷新文件清单、排除目标锁文件自身，并将 `check`/`scan`/`stats` 结果缓存复用至 `audit`。
- 明确 `doctor` 端点可达性状态输出（`reachable (HTTP <status>)`），并优化完善 `README.md`。

## 1.0.0rc2

### 变更

- 更新包元信息 URL、README 徽章/pre-commit 示例与 SARIF `informationUri`，对齐更名后的仓库 `YOIMIYA66/aistudio-dataset-guard`。
- 将包版本递增至 `1.0.0rc2` 以完成 PyPI Trusted Publishing 实发验证。

## 1.0.0rc1

首个打包发布的候选版本。原有的单脚本工具升级为完整 PyPI CLI 与 Python SDK，仅依赖 `requests`（零额外运行时依赖），具备严格 PEP 561 类型标注（`mypy --strict`）。

### 新增

- 模块化 `src/` 包结构：`client`、`paths`、`snapshot`、`lfs`、`manifest`、`verifier`、`cleanup`、`inspector`、`ignore`、`receipt`、`sanitizer`、`formatting`、`sdk`、`reporters`、`models`、`config`、`exceptions`、`lifecycle`、`pipeline`、`profiler`、`sarif`、`security`、`transform`、`cli`。
- 公开 Python SDK（`GuardClient`、`load_project_config`、`build_receipt`、`verify_against_lock`、`verify_remote_against_lock`、`fix_dataset_files`、`split_dataset_file`、`load_upload_state`、`save_upload_state`）。
- 项目级配置自动发现（`.aistudio-guard.toml`、`aistudio-guard.toml` 或 `pyproject.toml` 的 `[tool.aistudio-guard]`，并为 Python 3.9/3.10 提供零依赖 TOML 解析回退）。
- 覆盖 `check`、`fix`、`upload`、`sync`、`verify`、`lock` 的 `.guardignore` 与可重复 `--exclude` 过滤规则。
- 22 个核心子命令：`audit`、`pipeline`、`filter`、`init`、`check`、`scan`、`convert`、`sample`、`stats`、`fix`、`split`、`upload`、`sync`、`pull`、`diff`、`ls`、`verify`、`lock`、`clean`、`init-card`、`doctor`、`completion`。
- 原生 `.pre-commit-hooks.yaml`，支持在 Git pre-commit 阶段自动运行 `aistudio-guard check --deep` 与 `fix --apply`。
- 高并发网络韧性：`HTTPAdapter` 连接池、连接/读取超时拆分、有界抖动指数退避、线程安全共享 `_RateLimitGate` 429 门控、RFC 7231 `Retry-After` 解析、目录遍历环路保护与幂等 Git blob SHA-1 写入恢复。
- 端到端安全边界：冲突感知的 `.gitattributes` 事务回滚、恒定时间 `hmac.compare_digest()` 清单校验、16 MiB 清单上限、全链路符号链接拒绝与强制敏感凭证脱敏。
- Policy-as-Code 质量门禁（`.aistudio-guard.toml`）、结构化 `--json` `Report.data` 输出、CLI 子命令拼写纠错、`GuardClient` SDK 对等能力、`SECURITY.md`、`CONTRIBUTING.md`、`docs/architecture.md`、`@pytest.mark.live` 联调测试及中英双语 README。

### 变更

- `scripts/upload_real_files.py` 保留为轻量兼容层，原有命令行参数与 TAB 分隔输出协议保持 100% 兼容。
- 文档（`README.md`、`README_EN.md`）改用 PyPI 兼容的绝对资源链接。
