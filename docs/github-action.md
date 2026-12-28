# AI Studio Dataset Guard GitHub Action

Audit **any** AI/ML training dataset repository (local, Hugging Face, ModelScope, Kaggle, or Baidu AI Studio) for readiness, leaked secrets, PII, and cross-split data leakage directly in CI — **100% offline, no AI Studio account or token required**.
The action wraps `aistudio-guard audit` and can publish results three ways:

- **SARIF** → GitHub Code Scanning annotations on the pull request diff.
- **GitHub Step Summary** → a rendered readiness report on every run.
- **Sticky PR comment** → a single comment that is updated in place on each push.

<p align="center">
  <img alt="GitHub Action sticky PR comment preview" src="https://raw.githubusercontent.com/YOIMIYA66/aistudio-dataset-guard/main/docs/assets/screenshots/pr-sticky-comment.png" width="94%" />
</p>

## Copy-paste PR gate for any dataset repository (10 lines)

Works out of the box on any Hugging Face, ModelScope, or local ML dataset repo with zero extra tokens — checks JSONL/CSV health, leaked secrets/PII, and `train`/`val`/`test` cross-split leakage on every pull request:

```yaml
name: Dataset PR Guard
on: [pull_request]
permissions: { contents: read, security-events: write, pull-requests: write }
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: YOIMIYA66/aistudio-dataset-guard@v1
        with: { path: data, check-leakage: 'true', comment-pr: 'true' }
```

## Minimal workflow

Runs the audit on every pull request with the defaults and uploads SARIF to Code
Scanning. That is all most repositories need.

```yaml
name: Dataset Guard
on: [pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: YOIMIYA66/aistudio-dataset-guard@v1
```

## Full pull-request gate

A stricter gate that pins an SFT schema, checks multimodal media references,
enables Parquet stats, diffs against a committed baseline lockfile, and posts a
sticky PR comment. It needs write access to pull requests and security events.

```yaml
name: Dataset Guard PR Gate
on:
  pull_request:
permissions:
  contents: read
  security-events: write
  pull-requests: write
jobs:
  guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: YOIMIYA66/aistudio-dataset-guard@v1
        with:
          path: datasets/my-corpus
          min-score: '90'
          schema: openai-chat
          check-media: 'true'
          check-leakage: 'true'
          near-leakage: 'true'
          check-quality: 'true'
          parquet: 'true'
          baseline: dataset.lock.json
          baseline-audit: baseline-audit.json
          max-score-drop: '0'
          comment-pr: 'true'
```

> The audit step is designed to keep running after a failed audit so the PR
> comment, Step Summary, action outputs and SARIF upload all happen **before**
> the job is failed with the audit's exit code.

## Inputs

| Input | Default | Description |
| --- | --- | --- |
| `path` | `.` | Dataset directory or file to audit. |
| `min-score` | `80` | Minimum readiness score (0–100) required to pass. |
| `schema` | `''` | SFT/DPO schema preset: `openai-chat`, `openai-tools`, `sharegpt`, `alpaca`, `dpo`, `auto`. Forwarded only when the installed CLI supports it. |
| `check-media` | `false` | Enable multimodal asset reference integrity checks when supported. |
| `check-leakage` | `false` | Enable `train`/`val`/`test` cross-split data leakage detection when supported. |
| `near-leakage` | `false` | Enable 64-bit SimHash + LSH near-duplicate cross-split leakage detection when supported. |
| `benchmark` | `''` | Optional local benchmark file or directory to check for training set contamination. |
| `check-quality` | `false` | Enable streaming quality degradation probes (extreme length, empty/refusal drift, DPO length bias, prompt collapse). |
| `parquet` | `false` | Install the optional `[parquet]` extra (`pyarrow`). |
| `baseline` | `''` | Optional baseline lockfile or directory used for the dataset diff in the PR comment. |
| `baseline-audit` | `''` | Optional baseline audit JSON report used for incremental quality regression gating (`### Quality Regression Gate`). |
| `max-score-drop` | `0` | Maximum allowed readiness score drop when `baseline-audit` is provided. |
| `sarif-file` | `aistudio-guard-audit.sarif` | SARIF 2.1.0 output path. |
| `html-file` | `aistudio-guard-readiness.html` | Self-contained HTML readiness report path. |
| `upload-sarif` | `true` | Upload SARIF to GitHub Code Scanning. |
| `comment-pr` | `false` | Upsert the sticky PR summary comment on `pull_request` events. |
| `github-token` | `${{ github.token }}` | Token used for PR commenting. |
| `package-version` | `''` | PyPI version to install (e.g. `1.6.6`), or `.` for the local checkout. Empty installs the latest release. |
| `python-version` | `3.12` | Python version for `actions/setup-python`. |
| `exclude` | `''` | Newline-separated ignore globs, passed as repeated `--exclude` flags. |

## Outputs

| Output | Description |
| --- | --- |
| `score` | Readiness score (0–100). |
| `grade` | Readiness letter grade (`A+`, `A`, `B`, `C`, `F`). |
| `ready` | `true` when the dataset is ready to release, otherwise `false`. |
| `sarif-file` | Path to the generated SARIF report. |
| `html-file` | Path to the generated HTML readiness report. |
| `summary-file` | Path to the rendered Markdown summary used for the PR comment. |

## Using the outputs

```yaml
      - uses: YOIMIYA66/aistudio-dataset-guard@v1
        id: guard
        with:
          path: datasets/my-corpus
      - run: echo "Score ${{ steps.guard.outputs.score }} (grade ${{ steps.guard.outputs.grade }})"
```

## Security notes

- Every action input is passed into `run:` blocks through step `env:` variables
  and referenced as quoted shell variables, never interpolated directly from
  `${{ inputs.* }}`. This prevents script injection from untrusted inputs such
  as `path` or `exclude`.
- File paths and finding messages rendered into the PR comment are escaped, so a
  malicious dataset file name cannot break the Markdown table or inject HTML.
- The action only requests the permissions it needs: `contents: read` to check
  out the repository, `security-events: write` to upload SARIF, and
  `pull-requests: write` only when `comment-pr: 'true'`.
