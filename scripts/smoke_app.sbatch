#!/bin/bash -l
#SBATCH --job-name=app-smoke
#SBATCH --time=00:05:00
#SBATCH --ntasks=1

# Add your site's account, partition, Modules startup and license setup here.
set -euo pipefail
source "${HPC_SMOKE_CHECK:?Run through the application installer with --slurm-smoke}"
