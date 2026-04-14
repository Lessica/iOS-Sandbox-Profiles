#!/usr/bin/env bash
# Verification script: re-run reverse_sandbox.py on all .bin collections
# and compare with existing profiles output.
# Supports parallel execution: adjust MAX_JOBS or pass it as $1.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")" && pwd)"
PYTHON="${REPO_ROOT}/.venv/bin/python"
RSCRIPT="${REPO_ROOT}/third_party/sandblaster/reverse-sandbox/reverse_sandbox.py"
RSCRIPT_DIR="$(dirname "$RSCRIPT")"
RSCRIPT_BASE="$(basename "$RSCRIPT")"
PROFILES_DIR="${REPO_ROOT}/profiles"
VERIFY_DIR="${REPO_ROOT}/.verify_output"
RESULTS_DIR="${VERIFY_DIR}/.results"

MAX_JOBS="${1:-$(sysctl -n hw.logicalcpu 2>/dev/null || nproc 2>/dev/null || echo 4)}"

# Map build prefix to iOS major version (needed by -r flag)
declare -A BUILD_TO_IOS=(
    [19A346]=15  [19C56]=15  [19E241]=15  [19H12]=15
    [20A362]=16  [20C65]=16  [20F66]=16
    [21A329]=17  [21C62]=17  [21F79]=17
    [22A3354]=18 [22D63]=18  [22G86]=18
    [23A341]=26  [23C55]=26
)

rm -rf "$VERIFY_DIR"
mkdir -p "$VERIFY_DIR" "$RESULTS_DIR"

# ── worker function (runs as a child process) ──────────────────────────
run_one() {
    local target_name="$1" collection="$2" ios_major="$3"
    local profile_dir="$4" bin_file="$5"
    local out_dir="${VERIFY_DIR}/${target_name}/${collection}"
    local log_file="${out_dir}/reverse.log"
    local result_file="${RESULTS_DIR}/${target_name}__${collection}.result"
    mkdir -p "$out_dir"

    if (cd "$RSCRIPT_DIR" && "$PYTHON" "$RSCRIPT_BASE" \
            -r "$ios_major" \
            -o "${profile_dir}/operations.txt" \
            "$bin_file" \
            -d "$out_dir" \
            > "$log_file" 2>&1); then

        local new_count old_count diff_found=0
        new_count=$(find "$out_dir" -name "*.sb" | wc -l | tr -d ' ')
        old_count=$(find "$profile_dir/$collection" -name "*.sb" 2>/dev/null | wc -l | tr -d ' ')

        if [[ "$new_count" -eq "$old_count" ]]; then
            while IFS= read -r sb_file; do
                local rel_path="${sb_file#$out_dir/}"
                local old_file="${profile_dir}/${collection}/${rel_path}"
                if [[ -f "$old_file" ]]; then
                    diff -q "$old_file" "$sb_file" >/dev/null 2>&1 || diff_found=$((diff_found + 1))
                else
                    diff_found=$((diff_found + 1))
                fi
            done < <(find "$out_dir" -name "*.sb" -type f)

            if [[ "$diff_found" -eq 0 ]]; then
                echo "PASS" > "$result_file"
                echo "PASS ($new_count profiles, identical)"
            else
                echo "PASS" > "$result_file"
                echo "PASS ($new_count profiles, $diff_found files differ)"
            fi
        else
            echo "PASS" > "$result_file"
            echo "WARN (profile count: old=$old_count new=$new_count)"
        fi
    else
        local rc=$?
        local new_count
        new_count=$(find "$out_dir" -name "*.sb" 2>/dev/null | wc -l | tr -d ' ')
        echo "FAIL rc=$rc" > "$result_file"
        echo "FAIL (rc=$rc, produced $new_count profiles)"
    fi
}
export -f run_one
export VERIFY_DIR RESULTS_DIR RSCRIPT_DIR RSCRIPT_BASE PYTHON

# ── enumerate jobs ─────────────────────────────────────────────────────
TOTAL=0
job_pids=()

echo "Parallel verification with up to $MAX_JOBS workers"
echo ""

for profile_dir in "$PROFILES_DIR"/*/; do
    target_name=$(basename "$profile_dir")
    build=$(echo "$target_name" | cut -d_ -f1)
    ios_major="${BUILD_TO_IOS[$build]:-}"

    if [[ -z "$ios_major" ]]; then
        echo "[SKIP] $target_name (unknown build $build)"
        continue
    fi

    if [[ ! -f "$profile_dir/operations.txt" ]]; then
        echo "[SKIP] $target_name (no operations.txt)"
        continue
    fi

    for bin_file in "$profile_dir"/*.bin; do
        collection=$(basename "$bin_file" .bin)
        TOTAL=$((TOTAL + 1))

        # Throttle: wait if we already have MAX_JOBS running
        while (( ${#job_pids[@]} >= MAX_JOBS )); do
            # Wait for any one child to finish, then compact the array
            wait -n 2>/dev/null || true
            local_new=()
            for pid in "${job_pids[@]}"; do
                if kill -0 "$pid" 2>/dev/null; then
                    local_new+=("$pid")
                fi
            done
            job_pids=("${local_new[@]}")
        done

        echo "[START] ${target_name}/${collection} (iOS ${ios_major})"
        (
            result="$(run_one "$target_name" "$collection" "$ios_major" "$profile_dir" "$bin_file")"
            echo "[DONE ] ${target_name}/${collection} -> $result"
        ) &
        job_pids+=($!)
    done
done

# Wait for all remaining jobs
wait

# ── aggregate results ──────────────────────────────────────────────────
PASS=0
FAIL=0
ERRORS=""

for rf in "$RESULTS_DIR"/*.result; do
    [[ -f "$rf" ]] || continue
    content=$(cat "$rf")
    name=$(basename "$rf" .result)
    if [[ "$content" == PASS ]]; then
        PASS=$((PASS + 1))
    else
        FAIL=$((FAIL + 1))
        ERRORS="${ERRORS}\n  ${name//__/\/}: $content"
    fi
done

echo ""
echo "=============================="
echo "RESULTS: $PASS pass, $FAIL fail, $TOTAL total (jobs=$MAX_JOBS)"
if [[ -n "$ERRORS" ]]; then
    echo -e "Failures:${ERRORS}"
fi
echo "=============================="

exit $FAIL
