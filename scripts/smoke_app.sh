#!/usr/bin/env bash
# Source after initializing your site's modules and license environment.
(
    set -euo pipefail
    work=$(mktemp -d)
    trap 'rm -rf -- "$work"' EXIT
    cd "$work"

    if [[ ${1:-} == --direct ]]; then
        executable=$HPC_SMOKE_EXE
    else
        module use "$HPC_SMOKE_MODULE_ROOT"
        module load "$HPC_SMOKE_MODULE"
        case "$HPC_SMOKE_APP" in
            matlab) executable=$(command -v matlab) ;;
            tecplot) executable=$(command -v tec360) ;;
        esac
        if [[ ! "$executable" -ef "$HPC_SMOKE_EXE" ]]; then
            printf 'Candidate module resolved to %s, expected %s\n' "$executable" "$HPC_SMOKE_EXE" >&2
            exit 1
        fi
    fi

    case "$HPC_SMOKE_APP" in
        matlab)
            unset MATLABPATH
            "$executable" -batch "$HPC_SMOKE_MATLAB_BATCH" </dev/null | tee matlab.log
            grep -qx 'HPC_MATLAB_VERIFY_OK' matlab.log
            ;;
        tecplot)
            version=$("$executable" -v 2>&1) || { printf '%s\n' "$version" >&2; exit 1; }
            printf '%s\n' "$version"
            year=${HPC_SMOKE_RELEASE%R?}
            revision=${HPC_SMOKE_RELEASE##*R}
            if ! [[ "$version" =~ (^|[^0-9])${year}(\.|[[:space:]]*[Rr](elease)?[[:space:]]*)${revision}([^0-9]|$) ]]; then
                printf 'Expected Tecplot release %s\n' "$HPC_SMOKE_RELEASE" >&2
                exit 1
            fi
            printf '%s\n' '#!MC 1410' '$!SAVELAYOUT "smoke.lay"' > smoke.mcr
            "$executable" -b -p smoke.mcr </dev/null
            if [[ ! -s smoke.lay ]]; then
                printf 'Tecplot batch mode did not create smoke.lay\n' >&2
                exit 1
            fi
            ;;
        *)
            printf 'Unknown smoke test application %s\n' "$HPC_SMOKE_APP" >&2
            exit 1
            ;;
    esac
    if [[ -n ${HPC_SMOKE_PASSED:-} ]]; then
        touch -- "$HPC_SMOKE_PASSED"
    fi
)
