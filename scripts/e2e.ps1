<#
.SYNOPSIS
  End-to-end check of the crib CLI with real key files on disk.

.DESCRIPTION
  Builds crib, makes two throwaway Ed25519 keys in a new temp folder, signs a small sample
  artifact as two attesters, and checks that verify passes and fails when it should. It also
  runs the independent Python signature check (scripts/xverify.py).

  Everything happens under a fresh folder in $env:TEMP, which is deleted at the end unless
  -Keep is given. Nothing in the repo is written. The keys are test keys and sign nothing real.

  Exit code 0 when every step passes, 1 otherwise.

.EXAMPLE
  pwsh -File scripts\e2e.ps1
  pwsh -File scripts\e2e.ps1 -Keep    # leave the temp folder for a look afterwards
#>
param([switch]$Keep)

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$tmp = Join-Path ([IO.Path]::GetTempPath()) ("crib-e2e-" + [Guid]::NewGuid().ToString('N').Substring(0, 8))
$script:failures = 0

function Find-Tool([string]$name, [string]$fallback) {
    $cmd = Get-Command $name -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    if ($fallback -and (Test-Path $fallback)) { return $fallback }
    throw "$name not found on PATH"
}

# Runs a native command, captures its output and exit code, and reports PASS or FAIL.
function Test-Step([string]$name, [int]$expectedExit, [scriptblock]$command, [scriptblock]$extraCheck) {
    $ErrorActionPreference = 'Continue'  # crib writes errors to stderr; that is an expected result here
    $out = & $command 2>&1 | Out-String
    $code = $LASTEXITCODE
    $ok = ($code -eq $expectedExit)
    if ($ok -and $extraCheck) { $ok = [bool](& $extraCheck $out) }
    if ($ok) {
        Write-Host "PASS  $name" -ForegroundColor Green
    } else {
        $script:failures++
        Write-Host "FAIL  $name (exit $code, expected $expectedExit)" -ForegroundColor Red
        Write-Host ($out.TrimEnd() -replace '(?m)^', '      ')
    }
    return $out
}

function Write-Bytes([string]$path, [string]$text) {
    New-Item -ItemType Directory -Force (Split-Path -Parent $path) | Out-Null
    [IO.File]::WriteAllBytes($path, [Text.Encoding]::UTF8.GetBytes($text))
}

function Write-Utf8([string]$path, [string]$text) {
    [IO.File]::WriteAllText($path, $text, [Text.UTF8Encoding]::new($false))
}

try {
    $go = Find-Tool 'go' $null
    $python = Find-Tool 'python' $null
    New-Item -ItemType Directory $tmp | Out-Null
    $keys = New-Item -ItemType Directory (Join-Path $tmp 'keys')
    $art = Join-Path $tmp 'art'
    $crib = Join-Path $tmp 'crib.exe'
    Write-Host "working in $tmp"

    Push-Location $repo
    try { & $go build -o $crib ./cmd/crib; if ($LASTEXITCODE -ne 0) { throw 'go build failed' } }
    finally { Pop-Location }

    # Sample artifact and an OpenFace-style manifest for it.
    $files = [ordered]@{
        'config.json'         = '{"hidden_size": 8}'
        'model.safetensors'   = 'weights-bytes'
        'tokenizer/vocab.txt' = "a`nb`n"
    }
    $entries = foreach ($name in $files.Keys) {
        $p = Join-Path $art $name
        Write-Bytes $p $files[$name]
        [ordered]@{ path = $name; size_bytes = (Get-Item $p).Length; sha256 = (Get-FileHash $p -Algorithm SHA256).Hash.ToLower() }
    }
    $manifest = Join-Path $tmp 'm.json'
    Write-Utf8 $manifest ([ordered]@{
            schema_version = 'openface.manifest.v1'; repo_id = 'org/tiny'; repo_type = 'model'
            revision = ('a' * 40); infohash_v2 = ('b' * 64); files = @($entries)
        } | ConvertTo-Json -Depth 5)

    # Keys.
    $aliceKey = Join-Path $keys 'alice.key'
    $bobKey = Join-Path $keys 'bob.key'
    $alicePub = (Test-Step 'keygen alice' 0 { & $crib keygen --out $aliceKey }) -replace '(?s).*public key: (ed25519:[0-9a-f]{64}).*', '$1'
    $bobPub = (Test-Step 'keygen bob' 0 { & $crib keygen --out $bobKey }) -replace '(?s).*public key: (ed25519:[0-9a-f]{64}).*', '$1'
    Test-Step 'keygen refuses to overwrite a key' 2 { & $crib keygen --out $aliceKey } | Out-Null

    # Encrypted keys. The passphrase comes from a file: the script has no terminal to ask on.
    $passFile = Join-Path $keys 'pass.txt'
    $carolKey = Join-Path $keys 'carol.key.age'
    $aliceEnc = Join-Path $keys 'alice.key.age'
    $nope = Join-Path $tmp 'nope.crib.json'
    Write-Utf8 $passFile "e2e test passphrase`n"
    # crib refuses a passphrase file other users can read, and the temp folder may let them.
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    icacls $passFile /inheritance:r /grant:r "${me}:F" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls could not restrict $passFile" }
    $env:CRIB_PASSPHRASE_FILE = $passFile
    try {
        Test-Step 'keygen --encrypt' 0 { & $crib keygen --encrypt --out $carolKey } | Out-Null
        if ((Get-Content -Raw $carolKey).StartsWith('-----BEGIN AGE ENCRYPTED FILE-----')) {
            Write-Host 'PASS  encrypted key file is an age file' -ForegroundColor Green
        } else { $script:failures++; Write-Host 'FAIL  encrypted key file is not an age file' -ForegroundColor Red }
        $rules = @((Get-Acl $carolKey).Access)
        if ($rules.Count -eq 1 -and $rules[0].IdentityReference.Value -eq [Security.Principal.WindowsIdentity]::GetCurrent().Name -and (Get-Acl $carolKey).AreAccessRulesProtected) {
            Write-Host 'PASS  key file is readable by its owner only' -ForegroundColor Green
        } else { $script:failures++; Write-Host 'FAIL  key file access list is not owner-only' -ForegroundColor Red }
        Test-Step 'key encrypt keeps the public key' 0 { & $crib key encrypt --in $aliceKey --out $aliceEnc } { param($o) $o -match [regex]::Escape($alicePub) } | Out-Null
        Test-Step 'key encrypt refuses an encrypted key' 2 { & $crib key encrypt --in $aliceEnc --out $nope } | Out-Null
        Test-Step 'sign with an encrypted key' 0 { & $crib sign --key $aliceEnc --manifest $manifest --dir $art --out $nope } | Out-Null
        Remove-Item $nope
        Write-Utf8 $passFile "not the passphrase`n"
        Test-Step 'wrong passphrase is refused' 2 { & $crib sign --key $aliceEnc --manifest $manifest --dir $art --out $nope } { param($o) $o -match 'wrong passphrase' } | Out-Null
    }
    finally { Remove-Item Env:CRIB_PASSPHRASE_FILE }
    # With no passphrase file and no terminal (stdin is a pipe), crib says how to give one.
    Test-Step 'encrypted key with no passphrase source is refused' 2 { '' | & $crib sign --key $aliceEnc --manifest $manifest --dir $art --out $nope } { param($o) $o -match 'CRIB_PASSPHRASE_FILE' } | Out-Null

    # Sign. Bob's note carries an escape sequence that verify must not print raw.
    $alice = Join-Path $tmp 'alice.crib.json'
    $bob = Join-Path $tmp 'bob.crib.json'
    Test-Step 'sign as alice' 0 { & $crib sign --key $aliceKey --manifest $manifest --dir $art --check 'license.read=pass:apache-2.0' --name-hint alice --out $alice } | Out-Null
    $esc = [char]27
    Test-Step 'sign as bob' 0 { & $crib sign --key $bobKey --manifest $manifest --dir $art --check 'weights.loaded=pass:smoke test' --note "hello $esc[31mRED" --out $bob } | Out-Null

    $trust = Join-Path $tmp 'trust.txt'
    Write-Utf8 $trust "$alicePub alice`n$bobPub bob`nthreshold 2`n"

    # Verify.
    $out = Test-Step 'verify: two trusted attesters meet threshold 2' 0 { & $crib verify --policy $trust --manifest $manifest --dir $art $alice $bob } { param($o) $o -match 'policy MET' }
    if ($out.Contains([string]$esc)) {
        $script:failures++; Write-Host 'FAIL  verify output contains a raw escape character' -ForegroundColor Red
    } else { Write-Host 'PASS  verify output has no raw escape characters' -ForegroundColor Green }
    Test-Step 'verify: one attester does not meet threshold 2' 1 { & $crib verify --policy $trust --manifest $manifest --dir $art $alice } | Out-Null
    Test-Step 'verify: same attester twice does not meet threshold 2' 1 { & $crib verify --policy $trust --manifest $manifest --dir $art $alice $alice } | Out-Null
    Test-Step 'python cross-check: both signatures verify' 0 { & $python -I (Join-Path $repo 'scripts\xverify.py') $alice $bob } | Out-Null

    # Tamper with a file, then put it back.
    $model = Join-Path $art 'model.safetensors'
    $orig = [IO.File]::ReadAllBytes($model)
    $bad = [byte[]]$orig.Clone(); $bad[0] = $bad[0] -bxor 1
    [IO.File]::WriteAllBytes($model, $bad)
    Test-Step 'verify: one flipped byte fails' 1 { & $crib verify --policy $trust --manifest $manifest --dir $art $alice $bob } { param($o) $o -match 'model\.safetensors: sha256 does not match' } | Out-Null
    [IO.File]::WriteAllBytes($model, $orig)

    # An extra file nobody attested.
    $extra = Join-Path $art 'modeling_extra.py'
    Write-Bytes $extra 'import os'
    Test-Step 'verify: unattested extra file fails' 1 { & $crib verify --policy $trust --dir $art $alice $bob } { param($o) $o -match 'in folder but not attested' } | Out-Null
    Remove-Item $extra

    # Backdate Alice's sidecar without re-signing.
    $envelope = Get-Content -Raw $alice | ConvertFrom-Json
    $payload = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($envelope.payload))
    $envelope.payload = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($payload -replace '"attested_at":"[^"]*"', '"attested_at":"2025-01-01T00:00:00Z"')))
    $forged = Join-Path $tmp 'alice-backdated.crib.json'
    Write-Utf8 $forged ($envelope | ConvertTo-Json -Depth 5)
    Test-Step 'verify: backdated sidecar is INVALID' 1 { & $crib verify --policy $trust --manifest $manifest --dir $art $forged $bob } { param($o) $o -match 'INVALID' } | Out-Null
    Test-Step 'python cross-check: backdated sidecar fails' 1 { & $python -I (Join-Path $repo 'scripts\xverify.py') $forged } | Out-Null

    # A key the policy does not list.
    $strangerKey = Join-Path $keys 'stranger.key'
    $stranger = Join-Path $tmp 'stranger.crib.json'
    & $crib keygen --out $strangerKey | Out-Null
    & $crib sign --key $strangerKey --manifest $manifest --dir $art --out $stranger | Out-Null
    Test-Step 'verify: untrusted key is shown but not counted' 1 { & $crib verify --policy $trust --manifest $manifest --dir $art $alice $stranger } { param($o) $o -match 'not in your policy' } | Out-Null

    # Witness log (plan step 4). A log operator key, a witness key, and a witness state file
    # that would normally live on the witness's own machine.
    $opKey = Join-Path $keys 'log-operator.key'
    $witKey = Join-Path $keys 'witness.key'
    $null = & $crib keygen --out $opKey
    $witPub = (& $crib keygen --out $witKey | Out-String) -replace '(?s).*public key: (ed25519:[0-9a-f]{64}).*', '$1'
    $log = Join-Path $tmp 'log'
    $state = Join-Path $tmp 'witness-state.json'
    $origin = 'cribprotocol.com/log/e2e'
    $logPub = (Test-Step 'log init' 0 { & $crib log init --dir $log --origin $origin --key $opKey }) -replace '(?s).*log key: (ed25519:[0-9a-f]{64}).*', '$1'
    $cosign = { & $crib witness cosign --dir $log --origin $origin --log-key $logPub --name witness-b --key $witKey --state $state }

    Test-Step 'log add alice and bob' 0 { & $crib log add --dir $log --key $opKey $alice $bob } { param($o) $o -match 'added 2 new entries' } | Out-Null
    Test-Step 'log add again adds nothing' 0 { & $crib log add --dir $log --key $opKey $alice } { param($o) $o -match 'added 0 new entries' } | Out-Null
    Test-Step 'log add refuses an invalid sidecar' 2 { & $crib log add --dir $log --key $opKey $forged } | Out-Null
    Test-Step 'witness cosigns checkpoint 2' 0 $cosign { param($o) $o -match 'cosigned checkpoint 2' } | Out-Null
    Test-Step 'log add stranger' 0 { & $crib log add --dir $log --key $opKey $stranger } | Out-Null

    $trustLog = Join-Path $tmp 'trust-with-log.txt'
    Write-Utf8 $trustLog "$alicePub alice`n$bobPub bob`nthreshold 2`nlog $origin $logPub`nwitness witness-b $witPub`n"
    $logOut = Test-Step 'verify --log: alice witnessed, stranger logged but not yet witnessed' 0 {
        & $crib verify --policy $trustLog --manifest $manifest --dir $art --log $log $alice $bob $stranger
    } { param($o) ($o -match 'entry 0 of .*existed no later than') -and ($o -match 'entry 2 of .*no cosignature yet') }
    Test-Step 'witness cosigns the grown log' 0 $cosign { param($o) $o -match 'cosigned checkpoint 3' } | Out-Null
    # Cosignature times are whole seconds, and a refresh in the same second is refused as a
    # stuck clock, so let the clock move first.
    Start-Sleep -Seconds 2
    Test-Step 'witness again: refreshes its cosignature' 0 $cosign { param($o) $o -match 'refreshed witness-b' } | Out-Null

    # Someone edits entries.txt behind the log's back: verify refuses the whole log.
    $entries = Join-Path $log 'entries.txt'
    $saved = [IO.File]::ReadAllText($entries)
    Write-Utf8 $entries ('0' * 64 + "`n" + ($saved -split "`n", 2)[1])
    Test-Step 'verify --log: edited entries.txt is refused' 2 { & $crib verify --policy $trustLog --dir $art --log $log $alice } { param($o) $o -match 'does not match entries' } | Out-Null
    Write-Utf8 $entries $saved

    # Discovery, withdrawal, require-log.
    Test-Step 'verify: --dir is required unless --manifest-only' 2 { & $crib verify --policy $trust --manifest $manifest $alice $bob } | Out-Null
    Test-Step 'verify --manifest-only says files were not checked' 0 { & $crib verify --policy $trust --manifest $manifest --manifest-only $alice $bob } { param($o) $o -match 'files on disk: NOT CHECKED' } | Out-Null
    Test-Step 'verify --log finds the sidecars for the manifest' 0 {
        & $crib verify --policy $trustLog --manifest $manifest --dir $art --log $log
    } { param($o) $o -match 'found 2 sidecar.*1 more by other keys not read' } | Out-Null

    $bobDoc = Join-Path $log ('sidecars\' + ($saved -split "`n")[1] + '.crib.json')
    $bobDocSaved = [IO.File]::ReadAllBytes($bobDoc)
    Remove-Item $bobDoc
    Test-Step 'witness refuses a log entry with no published sidecar' 2 $cosign { param($o) $o -match 'no published' } | Out-Null
    Test-Step 'verify --log refuses it too' 2 { & $crib verify --policy $trustLog --dir $art --log $log $alice } | Out-Null
    [IO.File]::WriteAllBytes($bobDoc, $bobDocSaved)

    $withdrawal = Join-Path $tmp 'alice-withdraws.crib.json'
    $oldLog = Join-Path $tmp 'log-old'  # a copy kept from before the withdrawal
    Copy-Item -Recurse $log $oldLog
    Test-Step 'withdraw refuses another key''s sidecar' 2 { & $crib withdraw --key $aliceKey --out (Join-Path $tmp 'nope.json') $bob } | Out-Null
    Test-Step 'alice withdraws her sidecar' 0 { & $crib withdraw --key $aliceKey --out $withdrawal --reason 'licence check was wrong' $alice } | Out-Null
    Test-Step 'log add the withdrawal' 0 { & $crib log add --dir $log --key $opKey $withdrawal } { param($o) $o -match 'added 1 new' } | Out-Null
    Test-Step 'witness cosigns checkpoint 4' 0 $cosign { param($o) $o -match 'cosigned checkpoint 4' } | Out-Null
    $wdOut = Test-Step 'verify --log: withdrawn sidecar no longer counts, policy not met' 1 {
        & $crib verify --policy $trustLog --manifest $manifest --dir $art --log $log
    } { param($o) $o -match 'WITHDRAWN by the attester: licence check was wrong' }

    $alice2 = Join-Path $tmp 'alice-unlogged.crib.json'
    $null = & $crib sign --key $aliceKey --manifest $manifest --dir $art --note 'never logged' --out $alice2
    $trustReq = Join-Path $tmp 'trust-require-log.txt'
    Write-Utf8 $trustReq "$alicePub alice`n$bobPub bob`nlog $origin $logPub`nwitness witness-b $witPub`nlog-fresh 1 1h`nrequire-log`n"
    Test-Step 'require-log: a sidecar not in the log does not count' 1 {
        & $crib verify --policy $trustReq --manifest $manifest --dir $art --log $log $alice2
    } { param($o) $o -match 'NOT LOGGED' } | Out-Null
    Test-Step 'require-log: verify without --log is refused' 2 { & $crib verify --policy $trustReq --dir $art $bob } | Out-Null
    Test-Step 'require-log: bob, logged and not withdrawn, counts' 0 { & $crib verify --policy $trustReq --dir $art --log $log $bob } | Out-Null

    # Freshness: an old copy of the log is refused once its newest cosignature is older than
    # log-fresh allows. Here 3 seconds, so the test does not wait long.
    $trustNoFresh = Join-Path $tmp 'trust-no-fresh.txt'
    Write-Utf8 $trustNoFresh "$alicePub alice`nlog $origin $logPub`nrequire-log`n"
    Test-Step 'require-log without log-fresh is refused' 2 { & $crib verify --policy $trustNoFresh --dir $art --log $log $bob } { param($o) $o -match 'needs a log-fresh' } | Out-Null
    $trustFresh = Join-Path $tmp 'trust-fresh.txt'
    Write-Utf8 $trustFresh "$alicePub alice`n$bobPub bob`nlog $origin $logPub`nwitness witness-b $witPub`nlog-fresh 1 3s`nrequire-log`n"
    Start-Sleep -Seconds 4
    Test-Step 'log-fresh: the copy from before the withdrawal is refused as stale' 2 {
        & $crib verify --policy $trustFresh --manifest $manifest --dir $art --log $oldLog
    } { param($o) $o -match 'stale copy' } | Out-Null
    Test-Step 'witness refreshes its cosignature on checkpoint 4' 0 $cosign { param($o) $o -match 'refreshed witness-b.*checkpoint 4' } | Out-Null
    Test-Step 'log-fresh: the current log is fresh and alice is withdrawn' 0 {
        & $crib verify --policy $trustFresh --manifest $manifest --dir $art --log $log
    } { param($o) ($o -match 'WITHDRAWN') -and ($o -match 'newest cosignature from your witnesses: witness-b') } | Out-Null

    # The operator rebuilds the log with the same key and origin but a different order: a
    # consistent, freshly signed log whose history differs from what the witness cosigned.
    Remove-Item -Recurse -Force $log
    $null = & $crib log init --dir $log --origin $origin --key $opKey
    $null = & $crib log add --dir $log --key $opKey $bob $alice $stranger $withdrawal
    Test-Step 'witness refuses rewritten history' 2 $cosign { param($o) $o -match 'rewritten' } | Out-Null

    # The operator rolls the log back to fewer entries.
    Remove-Item -Recurse -Force $log
    $null = & $crib log init --dir $log --origin $origin --key $opKey
    $null = & $crib log add --dir $log --key $opKey $alice
    Test-Step 'witness refuses a rollback' 2 $cosign { param($o) $o -match 'shrank' } | Out-Null

    Write-Host ''
    Write-Host 'Sample verify output:'
    Write-Host $out
    Write-Host 'Sample verify --log output:'
    Write-Host $logOut
    Write-Host 'Sample withdrawal output:'
    Write-Host $wdOut
}
catch {
    $script:failures++
    Write-Host "ERROR $_" -ForegroundColor Red
}
finally {
    if ($Keep) { Write-Host "kept $tmp" }
    elseif (Test-Path $tmp) { Remove-Item -Recurse -Force $tmp }
}

if ($script:failures -eq 0) { Write-Host 'e2e: all steps passed' -ForegroundColor Green; exit 0 }
Write-Host "e2e: $($script:failures) step(s) failed" -ForegroundColor Red
exit 1
