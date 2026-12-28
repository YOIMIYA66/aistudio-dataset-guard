"""Human-friendly table formatting and shell completion scripts."""

from __future__ import annotations

from collections.abc import Sequence


def human_bytes(num_bytes: int | None) -> str:
    """Format a byte count into a compact human-readable string."""

    if num_bytes is None:
        return "-"
    units = ("B", "KiB", "MiB", "GiB", "TiB")
    value = float(num_bytes)
    for unit in units:
        if value < 1024.0 or unit == units[-1]:
            return f"{int(value)} B" if unit == "B" else f"{value:.2f} {unit}"
        value /= 1024.0
    return f"{num_bytes} B"


def format_throughput(num_bytes: int, elapsed_seconds: float) -> str:
    """Format transfer speed as a compact human-readable rate."""

    if elapsed_seconds <= 0:
        return "-"
    return f"{human_bytes(int(num_bytes / elapsed_seconds))}/s"


def format_eta(bytes_done: int, total_bytes: int, elapsed_seconds: float) -> str:
    """Format estimated remaining time as ``ETA MM:SS``."""

    if bytes_done <= 0 or total_bytes <= bytes_done or elapsed_seconds <= 0:
        return "ETA --:--"
    rate = bytes_done / elapsed_seconds
    remaining = int((total_bytes - bytes_done) / rate)
    mins, secs = divmod(max(0, remaining), 60)
    return f"ETA {mins:02d}:{secs:02d}"


def render_table(headers: Sequence[str], rows: Sequence[Sequence[str]]) -> str:
    """Render an aligned plain-text table with zero external dependencies."""

    str_headers = [str(h) for h in headers]
    str_rows = [[str(cell) for cell in row] for row in rows]
    widths = [len(h) for h in str_headers]
    for row in str_rows:
        for idx, cell in enumerate(row):
            if idx < len(widths) and len(cell) > widths[idx]:
                widths[idx] = len(cell)

    def _fmt_row(cells: Sequence[str]) -> str:
        return "  ".join(cell.ljust(widths[idx]) for idx, cell in enumerate(cells))

    lines = [
        _fmt_row(str_headers),
        "  ".join("-" * w for w in widths),
        *(_fmt_row(row) for row in str_rows),
    ]
    return "\n".join(lines)


_SUBCOMMANDS = "init audit pipeline check scan stats fix filter split convert sample upload verify sync pull diff ls clean lock init-card doctor completion"


def generate_completion(shell: str) -> str:
    """Generate a ready-to-eval shell completion script for bash, zsh, or powershell."""

    if shell == "bash":
        return f"""# Bash completion for aistudio-guard / aistudio-dataset-guard
_aistudio_guard_complete() {{
    local cur prev commands
    COMPREPLY=()
    cur="${{COMP_WORDS[COMP_CWORD]}}"
    prev="${{COMP_WORDS[COMP_CWORD-1]}}"
    commands="{_SUBCOMMANDS}"
    if [[ ${{COMP_CWORD}} -eq 1 ]]; then
        COMPREPLY=( $(compgen -W "${{commands}} --json --version --help" -- "${{cur}}") )
        return 0
    fi
    COMPREPLY=( $(compgen -W "--repo-id --branch --workers --json --help --verify --no-verify --dry-run --apply --deep --skip-unchanged --exclude --receipt --format --resume --state-file --max-lines --max-mb --dedupe-jsonl --sarif --fail-on-warning --overwrite --redact --to --val-ratio --seed --html --steps --min-chars --max-chars --require-keys --dedupe-normalized --upload-workers --min-score" -- "${{cur}}") )
}}
complete -F _aistudio_guard_complete aistudio-guard aistudio-dataset-guard
"""
    if shell == "zsh":
        return """#compdef aistudio-guard aistudio-dataset-guard
_aistudio_guard() {
    local -a commands
    commands=(
        'init:Scaffold .aistudio-guard.toml and .guardignore'
        'audit:0-100 dataset readiness score + self-contained HTML/SARIF report'
        'pipeline:Run declarative multi-step local dataset preparation pipeline'
        'filter:Stream-filter JSONL corpus by length, schema keys and near-dedupe'
        'check:Read-only preflight and deep dataset health check'
        'fix:Auto-fix UTF-8 BOM, CRLF endings and JSONL duplicates'
        'split:Stream-split large JSONL/CSV/TSV files into shards'
        'upload:Preflight, snapshot, upload and verify real files'
        'verify:Post-hoc audit of remote files and .gitattributes'
        'scan:Scan and optionally redact leaked secrets and PII before upload'
        'stats:Deep ML dataset profile (records, duplicates, token estimate, CSV nulls)'
        'convert:Convert between JSONL, CSV, TSV, OpenAI chat and ShareGPT formats'
        'sample:Deterministically sample or train/val split JSONL/CSV/TSV datasets'
        'sync:Terraform-style diff plan with optional --apply'
        'pull:Incrementally pull remote dataset with LFS-pointer blocking and SHA check'
        'diff:Compare two dataset directories or lockfiles with byte deltas'
        'ls:List remote dataset files and Git blob SHAs'
        'clean:Manifest-authorized remote cleanup'
        'lock:Generate or verify a cryptographic dataset.lock.json'
        'init-card:Generate a Dataset Card README.md'
        'doctor:Environment, token and endpoint health check'
        'completion:Output shell completion script'
    )
    _arguments -C '1: :->cmds' '*::arg:->args'
    case "$state" in
        cmds) _describe 'command' commands ;;
        args) _files ;;
    esac
}
compdef _aistudio_guard aistudio-guard aistudio-dataset-guard
"""
    if shell == "powershell":
        cmds_ps = ", ".join(f"'{c}'" for c in _SUBCOMMANDS.split())
        return f"""# PowerShell completion for aistudio-guard / aistudio-dataset-guard
Register-ArgumentCompleter -Native -CommandName @('aistudio-guard', 'aistudio-dataset-guard') -ScriptBlock {{
    param($wordToComplete, $commandAst, $cursorPosition)
    $commands = @({cmds_ps}, '--json', '--version', '--help')
    $commands | Where-Object {{ $_ -like "$wordToComplete*" }} | ForEach-Object {{
        [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
    }}
}}
"""
    raise ValueError(f"Unsupported shell: {shell}")
