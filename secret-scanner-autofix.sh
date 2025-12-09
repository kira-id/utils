#!/bin/bash

# Secret Scanner and Autofix Script
# Combines gitleaks and trufflehog scanning with optional git history cleaning
# Usage: ./secret-scanner-autofix.sh <folder_path> [--dry-run] [--no-history] [--flatten]

set -euo pipefail

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

ORIGINAL_WD="$(pwd)"

# Run-scoped IDs and paths
BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LOG_DIR="$BASE_DIR/logs"
mkdir -p "$LOG_DIR"

RUN_ID="$(date +%Y%m%d-%H%M%S)-$$"

LOG_FILE="$LOG_DIR/secret-scanner-$RUN_ID.log"
GITLEAKS_REPORT="$LOG_DIR/gitleaks-report-$RUN_ID.json"
TRUFFLEHOG_REPORT="$LOG_DIR/trufflehog-report-$RUN_ID.jsonl"
REPLACEMENTS_FILE="$LOG_DIR/replacements-$RUN_ID.txt"
LAST_BACKUP_FILE="$LOG_DIR/last_backup.txt"

DRY_RUN=false
NO_HISTORY=false
FLATTEN=false

log() {
    local level="$1"
    shift
    local message="$*"

    case "$level" in
        INFO)  echo -e "${GREEN}[INFO]${NC} $message" | tee -a "$LOG_FILE" ;;
        WARN)  echo -e "${YELLOW}[WARN]${NC} $message" | tee -a "$LOG_FILE" ;;
        ERROR) echo -e "${RED}[ERROR]${NC} $message" | tee -a "$LOG_FILE" ;;
        DEBUG) echo -e "${BLUE}[DEBUG]${NC} $message" | tee -a "$LOG_FILE" ;;
        *)     echo -e "[UNKNOWN] $message" | tee -a "$LOG_FILE" ;;
    esac
}

# Resolve absolute path robustly
resolve_repo_path() {
    local repo_path="$1"
    if [[ "$repo_path" == /* ]]; then
        echo "$repo_path"
    else
        echo "$ORIGINAL_WD/$repo_path"
    fi
}

# Check if a command exists
has_cmd() {
    command -v "$1" &>/dev/null
}

# Find an available filter-repo invocation
filter_repo_cmd() {
    if git filter-repo --help &>/dev/null; then
        echo "git filter-repo"
    elif has_cmd git-filter-repo; then
        echo "git-filter-repo"
    else
        return 1
    fi
}

show_help() {
    cat << EOF
Secret Scanner and Autofix Script

Usage: $0 <folder_path> [--dry-run] [--no-history] [--flatten]

Arguments:
    folder_path    Path to the git repository to scan and clean
    --dry-run      Run in simulation mode (no actual changes to git history)
    --no-history   Only scan current files, skip git history scanning/rewriting
    --flatten      Flatten git history into a single commit after cleaning

Description:
    Combines gitleaks and trufflehog for secret detection.
    If --no-history is not set, it can rewrite history using git-filter-repo.

Requirements:
    - gitleaks
    - trufflehog
    - git-filter-repo (as "git filter-repo" or "git-filter-repo")
    - git
    - jq

Examples:
    $0 /path/to/repo
    $0 /path/to/repo --dry-run
    $0 /path/to/repo --no-history
    $0 /path/to/repo --flatten
EOF
}

check_dependencies() {
    log INFO "Checking dependencies..."

    local missing=()

    has_cmd gitleaks || missing+=("gitleaks")
    has_cmd trufflehog || missing+=("trufflehog")
    has_cmd git || missing+=("git")
    has_cmd jq || missing+=("jq")

    # filter-repo can be available as git subcommand or standalone
    if ! filter_repo_cmd &>/dev/null; then
        missing+=("git-filter-repo")
    fi

    if [ ${#missing[@]} -ne 0 ]; then
        log ERROR "Missing required tools: ${missing[*]}"
        exit 1
    fi

    log INFO "All dependencies are available."
}

validate_input() {
    if [ $# -eq 0 ]; then
        show_help
        exit 1
    fi

    local folder_path="$1"

    if [[ "$folder_path" == --* ]]; then
        log ERROR "Missing folder_path. First argument must be a folder path."
        show_help
        exit 1
    fi

    shift || true

    while [ $# -gt 0 ]; do
        case "$1" in
            --dry-run)
                DRY_RUN=true
                log INFO "Running in DRY-RUN mode"
                shift
                ;;
            --no-history)
                NO_HISTORY=true
                log INFO "NO-HISTORY mode enabled"
                shift
                ;;
            --flatten)
                FLATTEN=true
                log INFO "FLATTEN mode enabled"
                shift
                ;;
            *)
                log ERROR "Unknown option: $1"
                show_help
                exit 1
                ;;
        esac
    done

    local abs_repo_path
    abs_repo_path=$(resolve_repo_path "$folder_path")

    if [ ! -d "$abs_repo_path" ]; then
        log ERROR "Folder does not exist: $abs_repo_path"
        exit 1
    fi

    if ! git -C "$abs_repo_path" rev-parse --is-inside-work-tree &>/dev/null; then
        log ERROR "Not a git repository: $abs_repo_path"
        exit 1
    fi
}

count_gitleaks_findings() {
    if [ -f "$GITLEAKS_REPORT" ] && [ -s "$GITLEAKS_REPORT" ]; then
        jq 'length' "$GITLEAKS_REPORT" 2>/dev/null || echo "0"
    else
        echo "0"
    fi
}

count_trufflehog_findings() {
    if [ -f "$TRUFFLEHOG_REPORT" ] && [ -s "$TRUFFLEHOG_REPORT" ]; then
        # trufflehog --json outputs JSONL
        jq -s 'length' "$TRUFFLEHOG_REPORT" 2>/dev/null || echo "0"
    else
        echo "0"
    fi
}

scan_with_gitleaks() {
    local repo_path="$1"
    local abs_repo_path
    abs_repo_path=$(resolve_repo_path "$repo_path")

    log INFO "Running gitleaks scan on $abs_repo_path"

    # Prefer running from repo root for consistent behavior
    cd "$abs_repo_path"

    local args=(detect --source "." --report-format=json --report-path="$GITLEAKS_REPORT")

    if [ "$NO_HISTORY" = true ]; then
        # gitleaks v8 supports --no-git for working tree only
        args+=(--no-git)
        log INFO "Gitleaks NO-HISTORY mode: scanning working tree only"
    else
        log INFO "Gitleaks default mode: scanning repository (may include history depending on config/version)"
    fi

    # Do not let findings crash the script
    if gitleaks "${args[@]}" --verbose; then
        log INFO "Gitleaks scan completed"
    else
        log WARN "Gitleaks reported findings"
    fi

    local findings
    findings=$(count_gitleaks_findings)
    if [ "$findings" -gt 0 ]; then
        log INFO "Gitleaks found $findings potential secrets"
        return 0
    fi

    log INFO "No secrets found by gitleaks"
    return 1
}

scan_with_trufflehog() {
    local repo_path="$1"
    local abs_repo_path
    abs_repo_path=$(resolve_repo_path "$repo_path")

    log INFO "Running trufflehog scan on $abs_repo_path"

    # Do not rely on jq length of a non-array
    if [ "$NO_HISTORY" = true ]; then
        log INFO "Trufflehog NO-HISTORY mode: filesystem scan"
        if trufflehog filesystem "$abs_repo_path" --results=verified,unknown --json > "$TRUFFLEHOG_REPORT" 2>/dev/null; then
            log INFO "Trufflehog scan completed"
        else
            log WARN "Trufflehog reported findings"
        fi
    else
        log INFO "Trufflehog default mode: git scan with history"
        if trufflehog git "file://$abs_repo_path" --results=verified,unknown --json > "$TRUFFLEHOG_REPORT" 2>/dev/null; then
            log INFO "Trufflehog scan completed"
        else
            log WARN "Trufflehog reported findings"
        fi
    fi

    local findings
    findings=$(count_trufflehog_findings)
    if [ "$findings" -gt 0 ]; then
        log INFO "Trufflehog found $findings potential secrets"
        return 0
    fi

    log INFO "No secrets found by trufflehog"
    return 1
}

create_replacement_patterns() {
    log INFO "Creating replacement patterns..."
    : > "$REPLACEMENTS_FILE"

    local tmp_file
    tmp_file="$(mktemp)"
    : > "$tmp_file"

    # Extract secrets from gitleaks
    if [ -f "$GITLEAKS_REPORT" ] && [ -s "$GITLEAKS_REPORT" ]; then
        log INFO "Processing gitleaks results..."
        # .Secret is typically the raw secret value
        jq -r '.[] | .Secret // empty' "$GITLEAKS_REPORT" 2>/dev/null >> "$tmp_file" || true
    fi

    # Extract secrets from trufflehog JSONL
    if [ -f "$TRUFFLEHOG_REPORT" ] && [ -s "$TRUFFLEHOG_REPORT" ]; then
        log INFO "Processing trufflehog results..."
        # Each line is an object; .Raw may exist depending on version
        jq -r '.Raw // empty' "$TRUFFLEHOG_REPORT" 2>/dev/null >> "$tmp_file" || true
    fi

    # Clean, de-dup, and write replace-text lines
    local idx=0
    if [ -s "$tmp_file" ]; then
        # Remove blank lines, trim CR, dedup
        while IFS= read -r secret; do
            secret="${secret//$'\r'/}"
            [ -z "$secret" ] && continue

            local replacement="REDACTED_SECRET_$idx"
            echo "$secret==>$replacement" >> "$REPLACEMENTS_FILE"
            idx=$((idx + 1))
        done < <(grep -v '^[[:space:]]*$' "$tmp_file" | sort -u)
    fi

    rm -f "$tmp_file"

    log INFO "Created $idx specific replacement patterns"

    if [ "$idx" -eq 0 ]; then
        log WARN "No specific secret values extracted. History rewrite would be ineffective."
        log WARN "Consider using a manual replace-text file or refining scanner settings."
    fi
}

backup_repository() {
    local repo_path="$1"
    local abs_repo_path
    abs_repo_path=$(resolve_repo_path "$repo_path")

    local backup_path="${abs_repo_path}.backup.$(date +%Y%m%d-%H%M%S).$$"

    log INFO "Creating backup of repository..."

    if $DRY_RUN; then
        log INFO "DRY-RUN: Would backup repository to $backup_path"
        return 0
    fi

    if [ ! -d "$abs_repo_path" ] || [ ! -r "$abs_repo_path" ]; then
        log ERROR "Cannot read source repository: $abs_repo_path"
        return 1
    fi

    if cp -r "$abs_repo_path" "$backup_path"; then
        log INFO "Repository backed up to $backup_path"
        echo "$backup_path" > "$LAST_BACKUP_FILE"
        return 0
    fi

    log ERROR "Failed to create backup: $backup_path"
    return 1
}

flatten_git_history() {
    log INFO "Flattening repository history to single commit..."

    if $DRY_RUN; then
        log INFO "DRY-RUN: Would flatten git history"
        return 0
    fi

    local current_branch
    current_branch="$(git branch --show-current || true)"
    [ -z "$current_branch" ] && current_branch="main"

    local temp_branch="temp-flatten-$(date +%s)-$$"

    git checkout --orphan "$temp_branch"

    # May fail if index is empty
    git rm -rf . >/dev/null 2>&1 || true

    git add -A
    git commit -m "Flattened repository after secret cleanup ($(date +%Y-%m-%d))"

    # Replace old branch
    if git show-ref --verify --quiet "refs/heads/$current_branch"; then
        git branch -D "$current_branch"
    fi

    git branch -m "$current_branch"

    log INFO "Repository history flattened to single commit on $current_branch"
}

clean_git_history() {
    local repo_path="$1"
    local abs_repo_path
    abs_repo_path=$(resolve_repo_path "$repo_path")

    log INFO "Cleaning git history..."

    if $DRY_RUN; then
        log INFO "DRY-RUN: Would run git-filter-repo with replacements"
        if [ -f "$REPLACEMENTS_FILE" ]; then
            while IFS= read -r line; do
                log INFO "  $line"
            done < "$REPLACEMENTS_FILE"
        fi
        return 0
    fi

    # Avoid running history rewrite with zero patterns
    if [ ! -s "$REPLACEMENTS_FILE" ]; then
        log ERROR "Replacements file is empty. Refusing to rewrite history."
        return 1
    fi

    cd "$abs_repo_path"

    backup_repository "$repo_path"

    local cmd
    cmd="$(filter_repo_cmd)"

    log INFO "Running $cmd to clean history..."
    if $cmd --replace-text "$REPLACEMENTS_FILE" --force; then
        log INFO "Git history cleaned successfully"
    else
        log ERROR "Failed to clean git history"
        return 1
    fi

    if [ "$FLATTEN" = true ]; then
        flatten_git_history
    fi

    if git remote get-url origin &>/dev/null; then
        log WARN "Remote origin detected. You will likely need:"
        log WARN "  git push --force origin --all"
        log WARN "  git push --force origin --tags"
    fi
}

# Replace only current files for --no-history mode.
# This is conservative and uses git grep to limit scope.
replace_current_files_only() {
    local repo_path="$1"
    local abs_repo_path
    abs_repo_path=$(resolve_repo_path "$repo_path")

    log INFO "Replacing secrets in current files only..."

    if [ ! -s "$REPLACEMENTS_FILE" ]; then
        log ERROR "Replacements file not found or empty: $REPLACEMENTS_FILE"
        return 1
    fi

    cd "$abs_repo_path"

    local replacements_count=0

    while IFS= read -r line; do
        [ -z "$line" ] && continue
        [[ "$line" != *"==>"* ]] && continue

        # Parse OLD==>NEW safely
        local secret="${line%%==>*}"
        local replacement="${line#*==>}"

        [ -z "$secret" ] && continue
        [ -z "$replacement" ] && continue

        # Find files containing the secret using git-aware search
        # This avoids scanning huge binary trees.
        local files
        files="$(git grep -Il --fixed-strings -- "$secret" || true)"

        if [ -z "$files" ]; then
            continue
        fi

        # Replace using sed with a safer delimiter.
        # Escape delimiter and '&' in both pattern and replacement.
        local esc_secret esc_repl
        esc_secret="$(printf '%s' "$secret" | sed -e 's/[|\/&]/\\&/g')"
        esc_repl="$(printf '%s' "$replacement" | sed -e 's/[|\/&]/\\&/g')"

        # Apply to matched files
        while IFS= read -r f; do
            [ -z "$f" ] && continue
            sed -i "s|$esc_secret|$esc_repl|g" "$f" 2>/dev/null || true
        done <<< "$files"

        replacements_count=$((replacements_count + 1))
        log DEBUG "Replaced: $secret ==> $replacement"
    done < "$REPLACEMENTS_FILE"

    log INFO "Secrets replaced in current files ($replacements_count pattern passes)"
}

cleanup() {
    # Idempotent cleanup
    rm -f "$GITLEAKS_REPORT" "$TRUFFLEHOG_REPORT" 2>/dev/null || true
    # Do not remove replacements or logs by default
}

generate_summary() {
    local repo_path="$1"
    local summary_file="$LOG_DIR/scan-summary-$RUN_ID.txt"

    local mode_desc="Default (full history scan and clean)"
    if [ "$NO_HISTORY" = true ]; then
        mode_desc="Current files only (NO-HISTORY mode)"
    elif [ "$FLATTEN" = true ]; then
        mode_desc="Full scan with history flattening (FLATTEN mode)"
    fi

    local gl_count th_count
    gl_count="$(count_gitleaks_findings)"
    th_count="$(count_trufflehog_findings)"

    cat > "$summary_file" << EOF
Secret Scanner and Autofix Summary Report
========================================

Repository: $repo_path
Scan Date: $(date)
Mode: $([ "$DRY_RUN" = true ] && echo "DRY-RUN" || echo "LIVE")
Scanning Mode: $mode_desc

Scan Results:
-------------
Gitleaks Findings: $gl_count
Trufflehog Findings: $th_count

Replacement Patterns Created: $( [ -f "$REPLACEMENTS_FILE" ] && wc -l < "$REPLACEMENTS_FILE" || echo "0" )

Actions Taken:
--------------
$(if [ "$DRY_RUN" = true ]; then
    echo "- DRY-RUN mode (no changes made)"
else
    if [ "$NO_HISTORY" = true ]; then
        echo "- Replaced secrets in current tracked files"
    else
        echo "- Rewrote history with git-filter-repo"
        [ "$FLATTEN" = true ] && echo "- Flattened history to a single commit"
    fi
fi)

Backup:
-------
$( [ -f "$LAST_BACKUP_FILE" ] && cat "$LAST_BACKUP_FILE" || echo "None" )

Next Steps:
-----------
- Rotate any exposed credentials immediately
- Review reports for false positives
- Add pre-commit secret scanning (gitleaks or trufflehog)
- If you rewrote history, force-push all branches and tags

Log File: $LOG_FILE
Summary File: $summary_file
EOF

    log INFO "Summary report generated: $summary_file"
}

main() {
    local repo_path="${1:-}"

    log INFO "Starting secret scanner and autofix process..."
    log INFO "Repository: $repo_path"
    log INFO "Log file: $LOG_FILE"

    check_dependencies
    validate_input "$@"

    local gitleaks_found=false
    local trufflehog_found=false

    if scan_with_gitleaks "$repo_path"; then
        gitleaks_found=true
    fi

    if scan_with_trufflehog "$repo_path"; then
        trufflehog_found=true
    fi

    create_replacement_patterns

    if [ "$gitleaks_found" = false ] && [ "$trufflehog_found" = false ]; then
        log INFO "No secrets found by either scanner. Exiting."
        generate_summary "$repo_path"
        return 0
    fi

    if [ "$NO_HISTORY" = true ]; then
        log INFO "NO-HISTORY mode: skipping git history cleaning"

        if $DRY_RUN; then
            log INFO "DRY-RUN: Would replace secrets in current files"
            if [ -f "$REPLACEMENTS_FILE" ]; then
                while IFS= read -r line; do
                    log INFO "  $line"
                done < "$REPLACEMENTS_FILE"
            fi
        else
            replace_current_files_only "$repo_path"
        fi
    else
        clean_git_history "$repo_path"
    fi

    generate_summary "$repo_path"
    log INFO "Secret scanner and autofix process completed!"
}

trap cleanup EXIT
trap 'log ERROR "Script interrupted"; exit 130' INT
trap 'log ERROR "Script terminated"; exit 143' TERM

if [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; then
    show_help
    exit 0
fi

main "$@"
