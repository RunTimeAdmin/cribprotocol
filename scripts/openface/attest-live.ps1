<#
.SYNOPSIS
  Sign a real OpenFace archive (Qwen/Qwen2.5-0.5B) with the project's own attester key and
  add the sidecar to the published log.

.DESCRIPTION
  Like step5.ps1, but with the real keys instead of throwaway ones, and into the real log.
  Everything runs in throwaway golang containers. Model files stay on the Docker volume
  crib-attest, never on the host disk, and nothing is loaded or executed from them.

  1. fetch (skipped if already done, unless -Fetch): as in step5.ps1.
  2. sign and log, in one interactive container:
     - the attester key and the log operator key are mounted read-only, one file each, and
       you type their passphrases at the container's prompts;
     - the sidecar must be signed by -AttesterPub and meet the policy before it is logged,
       because a log entry can never be taken out;
     - log add appends it to -LogDir, then verify finds it in the log and checks it again.

  Nothing is committed or pushed. Look at the log folder's changes, then commit and push them.
  To free the ~1 GB afterwards:
    docker volume rm crib-attest

.EXAMPLE
  pwsh -File scripts/openface/attest-live.ps1 -KeyDir <folder with attester.key and log-operator.key> -LogDir <clone of the log repo>
#>
param(
    [Parameter(Mandatory)][string]$KeyDir,
    [Parameter(Mandatory)][string]$LogDir,
    # The published keys and log, as KEYS.md lists them.
    [string]$AttesterPub = 'ed25519:19a91c371793eb0221fbc7c3c49ad1ac76f2714e7c5d555f2f2dcc4e265c23e8',
    [string]$LogPub = 'ed25519:f275631534b7859a3700112e2911816b81ddb97e0b0f7fd576c7f27d12e89349',
    [string]$Origin = 'cribprotocol.com/log/test-1',
    [switch]$Fetch
)

$ErrorActionPreference = 'Stop'
function Stop-Run([string]$why) { Write-Host "attest-live: $why" -ForegroundColor Red; exit 2 }

$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$attester = Join-Path $KeyDir 'attester.key'
$logKey = Join-Path $KeyDir 'log-operator.key'
# Docker would make a missing bind source into an empty folder, so check before mounting.
foreach ($k in $attester, $logKey) { if (-not (Test-Path -LiteralPath $k -PathType Leaf)) { Stop-Run "no key file $k" } }
$LogDir = (Resolve-Path -LiteralPath $LogDir).Path
if (-not (Test-Path -LiteralPath (Join-Path $LogDir 'entries.txt') -PathType Leaf)) { Stop-Run "$LogDir holds no log (run crib log init first)" }

# Append only to the log as published: up to date, and nothing half done in the folder.
git -C $LogDir pull --ff-only --quiet
if ($LASTEXITCODE -ne 0) { Stop-Run "could not bring $LogDir up to date" }
if (git -C $LogDir status --porcelain) { Stop-Run "$LogDir has uncommitted changes; commit or discard them first" }

$image = 'golang:1.27-alpine'
$common = @('run', '--rm', '-v', "${repo}:/src:ro", '-v', 'crib-gomod:/go/pkg/mod', '-v', 'crib-attest:/work')

$done = $false
if (-not $Fetch) {
    $ErrorActionPreference = 'Continue'
    docker run --rm -v crib-attest:/work alpine:3 grep -q '^upstream  all ' /work/report.txt 2>$null
    $done = ($LASTEXITCODE -eq 0)
    $ErrorActionPreference = 'Stop'
}
if (-not $done) {
    Write-Host '== fetch (about 1 GB)'
    docker @common $image sh -c 'cd /src/scripts/openface/fetch && go build -o /tmp/fetch . && /tmp/fetch -repo Qwen/Qwen2.5-0.5B -out /work'
    if ($LASTEXITCODE -ne 0) { Stop-Run 'fetch failed' }
} else {
    Write-Host '== fetch already done (use -Fetch to redo it)'
}

docker @common -it `
    --mount "type=bind,src=$attester,dst=/keys/attester.key,readonly" `
    --mount "type=bind,src=$logKey,dst=/keys/log-operator.key,readonly" `
    --mount "type=bind,src=$LogDir,dst=/log" `
    -e "ORIGIN=$Origin" -e "ATTESTER_PUB=$AttesterPub" -e "LOG_PUB=$LogPub" `
    $image sh /src/scripts/openface/attest-in-container.sh
$code = $LASTEXITCODE
if ($code -eq 0) {
    Write-Host "attest-live: logged and verified; review, then commit and push $LogDir" -ForegroundColor Green
    git -C $LogDir status --short
} else { Write-Host "attest-live: failed (exit $code)" -ForegroundColor Red }
exit $code
