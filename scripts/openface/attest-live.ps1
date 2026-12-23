<#
.SYNOPSIS
  Sign a real OpenFace archive (Qwen/Qwen2.5-0.5B) with the project's own attester key and
  add the sidecar to the published log.

.DESCRIPTION
  Like step5.ps1, but with the real keys instead of throwaway ones, and into the real log.
  Everything runs in throwaway containers, from images pinned by digest. Model files stay on
  the Docker volume crib-attest, never on the host disk, and nothing is loaded or executed
  from them.

  1. build: compiles crib (and the fetch tool, if step 2 runs) with an empty module cache, so
     go.sum checks every dependency. No keys and no model files.
  2. fetch (skipped if already done, unless -Fetch): as in step5.ps1. Network, but no keys.
  3. sign: only the attester key, and no network. You type its passphrase at the prompt.
  4. log: only the log operator key, and no network. The sidecar must be signed by
     -AttesterPub and meet the policy before it is logged, because a log entry can never be
     taken out. log add appends it to a copy of the log, then verify finds it there and checks
     it again. Only then do the new files go into -LogDir.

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

# Copies what log add made in $from into the log $to: entries.txt and new checkpoints and
# documents, nothing else. A container wrote $from, so everything is checked before any copy.
function Copy-NewLogFiles([string]$from, [string]$to) {
    $new = @()
    foreach ($f in Get-ChildItem -LiteralPath $from -Recurse -Force) {
        $rel = [IO.Path]::GetRelativePath($from, $f.FullName).Replace('\', '/')
        if ($f.Attributes -band [IO.FileAttributes]::ReparsePoint) { Stop-Run "$rel in the new log is a link; $to is unchanged" }
        if ($f.PSIsContainer) { continue }
        if ($rel -cnotmatch '^(entries\.txt|checkpoints/(0|[1-9][0-9]*)|fresh/(0|[1-9][0-9]*)|(sidecars|withdrawals)/[0-9a-f]{64}\.crib\.json)\z') {
            Stop-Run "unexpected file $rel in the new log; $to is unchanged"
        }
        $dst = Join-Path $to $rel
        if ($rel -cne 'entries.txt' -and (Test-Path -LiteralPath $dst)) {
            if ((Get-FileHash -LiteralPath $dst).Hash -ne (Get-FileHash -LiteralPath $f.FullName).Hash) {
                Stop-Run "the new log changes $rel, which log add never does; $to is unchanged"
            }
            continue
        }
        $new += , @($f.FullName, $dst)
    }
    foreach ($n in $new) {
        New-Item -ItemType Directory -Force -Path (Split-Path $n[1]) | Out-Null
        Copy-Item -LiteralPath $n[0] -Destination $n[1]
    }
}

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

# The tags are for people; Docker goes by the digest. To update, take the new digest from
#   docker buildx imagetools inspect golang:1.27-alpine
$goImage = 'golang:1.27-alpine@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1'
$runImage = 'alpine:3@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc'

$done = $false
if (-not $Fetch) {
    $ErrorActionPreference = 'Continue'
    docker run --rm --network none -v crib-attest:/work:ro $runImage grep -q '^upstream  all ' /work/report.txt 2>$null
    $done = ($LASTEXITCODE -eq 0)
    $ErrorActionPreference = 'Stop'
}

# This run's own volumes: the programs, and the sidecar on its way from sign to log.
$run = [guid]::NewGuid().ToString('N')
$bin = "crib-bin-$run"
$out = "crib-out-$run"
$stage = Join-Path ([IO.Path]::GetTempPath()) "crib-log-$run"
$code = 1
try {
    Write-Host '== build'
    # The image has no git, so Go cannot stamp the commit; pass it in from this checkout, so the
    # sidecar's tool names the build (attest/version.go).
    $commit = git -C $repo rev-parse HEAD
    if ($LASTEXITCODE -ne 0 -or $commit -notmatch '^[0-9a-f]{40}$') { Stop-Run "could not read the commit of $repo" }
    $modified = if (git -C $repo status --porcelain) { 'true' } else { 'false' }
    $pkg = 'github.com/RunTimeAdmin/cribprotocol/attest'
    $build = "cd /src && go build -trimpath -ldflags '-X $pkg.vcsCommit=$commit -X $pkg.vcsModified=$modified' -o /out/crib ./cmd/crib"
    if (-not $done) { $build += ' && cd scripts/openface/fetch && go build -trimpath -o /out/fetch .' }
    docker run --rm -v "${repo}:/src:ro" -v "${bin}:/out" -e CGO_ENABLED=0 $goImage sh -c $build
    if ($LASTEXITCODE -ne 0) { Stop-Run 'build failed' }

    if (-not $done) {
        Write-Host '== fetch (about 1 GB)'
        docker run --rm --read-only --tmpfs /tmp -v "${bin}:/bin-crib:ro" -v crib-attest:/work `
            $runImage /bin-crib/fetch -repo Qwen/Qwen2.5-0.5B -out /work
        if ($LASTEXITCODE -ne 0) { Stop-Run 'fetch failed' }
    } else {
        Write-Host '== fetch already done (use -Fetch to redo it)'
    }

    # What sign and log share: no network, nothing writable but /tmp, /out and (for log)
    # /tmp/log. The log sits under /tmp because crib log add locks a file beside the log folder.
    $offline = @('run', '--rm', '-it', '--network', 'none', '--read-only', '--tmpfs', '/tmp',
        '--security-opt', 'no-new-privileges',
        '-v', "${bin}:/bin-crib:ro", '-v', 'crib-attest:/work:ro',
        '--mount', "type=bind,src=$(Join-Path $PSScriptRoot 'attest-in-container.sh'),dst=/attest.sh,readonly",
        '-e', "ORIGIN=$Origin", '-e', "ATTESTER_PUB=$AttesterPub", '-e', "LOG_PUB=$LogPub")

    docker @offline -v "${out}:/out" `
        --mount "type=bind,src=$attester,dst=/keys/attester.key,readonly" `
        $runImage sh /attest.sh sign
    if ($LASTEXITCODE -ne 0) { Stop-Run "signing failed (exit $LASTEXITCODE); nothing was logged" }

    # The container gets a copy of the log's files, never the clone: whatever can write to .git
    # can make git on this machine run programs.
    New-Item -ItemType Directory -Path $stage | Out-Null
    foreach ($n in 'entries.txt', 'checkpoints', 'fresh', 'sidecars', 'withdrawals') {
        $src = Join-Path $LogDir $n
        if (Test-Path -LiteralPath $src) { Copy-Item -LiteralPath $src -Destination $stage -Recurse }
    }
    docker @offline -v "${out}:/out:ro" `
        --mount "type=bind,src=$logKey,dst=/keys/log-operator.key,readonly" `
        --mount "type=bind,src=$stage,dst=/tmp/log" `
        $runImage sh /attest.sh log
    $code = $LASTEXITCODE
    if ($code -eq 0) { Copy-NewLogFiles $stage $LogDir }
} finally {
    $ErrorActionPreference = 'Continue'
    docker volume rm -f $bin $out 2>$null | Out-Null
    if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
}
if ($code -eq 0) {
    Write-Host "attest-live: logged and verified; review, then commit and push $LogDir" -ForegroundColor Green
    git -C $LogDir status --short
} else { Write-Host "attest-live: failed (exit $code); $LogDir is unchanged" -ForegroundColor Red }
exit $code
