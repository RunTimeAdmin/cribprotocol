<#
.SYNOPSIS
  Plan step 5: attest a real OpenFace archive (Qwen/Qwen2.5-0.5B) end to end, in Docker.

.DESCRIPTION
  Everything runs in throwaway golang containers. Downloaded model files stay on the Docker
  volume crib-step5, never on the host disk, and nothing is loaded or executed from them.

  1. fetch (skipped if already done, unless -Fetch): pulls the manifest from openface.co,
     checks its digest and witness signatures with OpenFace's own code, downloads every file
     from huggingface.co at the pinned revision, and checks each one against the manifest and
     against Hugging Face's own hashes.
  2. sign: two attesters sign, the sidecars go into a witness log, a witness cosigns, and
     crib verify checks it all. Keys live only in the container's /tmp.

  Exit 0 when verify meets the policy. To free the ~1 GB afterwards:
    docker volume rm crib-step5

.EXAMPLE
  pwsh -File scripts/openface/step5.ps1
#>
param([switch]$Fetch)

$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$image = 'golang:1.27-alpine'
$common = @('run', '--rm', '-v', "${repo}:/src:ro", '-v', 'crib-gomod:/go/pkg/mod', '-v', 'crib-step5:/work', $image)

$done = $false
if (-not $Fetch) {
    $ErrorActionPreference = 'Continue'
    docker run --rm -v crib-step5:/work alpine:3 grep -q '^upstream  all ' /work/report.txt 2>$null
    $done = ($LASTEXITCODE -eq 0)
    $ErrorActionPreference = 'Stop'
}

if (-not $done) {
    Write-Host '== fetch (about 1 GB)'
    docker @common sh -c 'cd /src/scripts/openface/fetch && go build -o /tmp/fetch . && /tmp/fetch -repo Qwen/Qwen2.5-0.5B -out /work'
    if ($LASTEXITCODE -ne 0) { Write-Host 'step5: fetch failed' -ForegroundColor Red; exit 1 }
} else {
    Write-Host '== fetch already done (use -Fetch to redo it)'
}

docker @common sh /src/scripts/openface/sign-in-container.sh
$code = $LASTEXITCODE
if ($code -eq 0) { Write-Host 'step5: policy MET on a real OpenFace archive' -ForegroundColor Green }
else { Write-Host "step5: failed (exit $code)" -ForegroundColor Red }
exit $code
