using namespace System.Security.Cryptography.X509Certificates
using namespace System.Security.Cryptography
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:GITHUB_REPOSITORY -ne 'dompling/NetVerge' -or
    $env:GITHUB_REF -ne 'refs/heads/test/windows-readonly-trust-status') { throw 'Hosted test branch only' }

# Compile first. Only the isolated test process receives the selected public DER.
$build = & cargo test --no-run --locked -p clash-verge --lib --features clippy,netverge-windows-test --message-format=json-render-diagnostics
if ($LASTEXITCODE -ne 0) { throw 'Cannot link Windows test binary' }
$tests = @($build | ForEach-Object { ConvertFrom-Json -InputObject $_ -AsHashtable } | Where-Object {
    $_.reason -eq 'compiler-artifact' -and $_.target.name -eq 'app_lib' -and $_.profile.test -and $_.executable
})
if ($tests.Count -ne 1) { throw 'Expected precisely one app_lib test executable' }
$exe = $tests[0].executable

function Get-PublicState([bool]$collect) {
    $state = @{}
    $candidates = @{}
    $now = [DateTime]::Now
    foreach ($where in @([StoreLocation]::LocalMachine, [StoreLocation]::CurrentUser)) {
        foreach ($kind in @([StoreName]::Root, [StoreName]::Disallowed)) {
            $key = "$where/$kind"
            $store = [X509Store]::new($kind, $where)
            try {
                try { $store.Open([OpenFlags]::ReadOnly -bor [OpenFlags]::OpenExistingOnly) }
                catch {
                    $hr = $_.Exception.GetBaseException().HResult.ToString('X8')
                    if ($kind -eq [StoreName]::Disallowed -and $hr -in @('80070002', '80092004')) {
                        $state[$key] = 'missing'
                        continue
                    }
                    throw "Read-only store unavailable: $key ($hr)"
                }
                $hashes = [Collections.Generic.List[string]]::new()
                foreach ($cert in $store.Certificates) {
                    try {
                        $sha = $cert.GetCertHashString([HashAlgorithmName]::SHA256).ToLowerInvariant()
                        $hashes.Add($sha)
                        if ($collect -and $key -eq 'LocalMachine/Root' -and $cert.Subject -ceq $cert.Issuer -and
                            $cert.Subject -match 'Microsoft.*Root' -and $cert.NotBefore -lt $now -and $cert.NotAfter -gt $now) {
                            $candidates[$sha] = $cert.RawData
                        }
                    } finally { $cert.Dispose() }
                }
                $hashes.Sort([StringComparer]::Ordinal)
                $state[$key] = $hashes -join ','
            } finally { $store.Dispose() }
        }
    }
    return @{ stores = $state; candidates = $candidates }
}

$before = Get-PublicState $true
if ($before.stores.Count -ne 4) { throw 'Incomplete public store snapshot' }
try {
    $selected = $null
    foreach ($sha in ($before.candidates.Keys | Sort-Object)) {
        $cert = [X509Certificate2]::new([byte[]]$before.candidates[$sha])
        $chain = [X509Chain]::new()
        try {
            # A base X.509 self-root check, not leaf, hostname, TLS or revocation validation.
            $chain.ChainPolicy.TrustMode = [X509ChainTrustMode]::System
            $chain.ChainPolicy.DisableCertificateDownloads = $true
            $chain.ChainPolicy.RevocationMode = [X509RevocationMode]::NoCheck
            $chain.ChainPolicy.VerificationFlags = [X509VerificationFlags]::NoFlag
            if ($chain.Build($cert) -and $chain.ChainElements.Count -eq 1 -and
                $chain.ChainElements[0].Certificate.GetCertHashString([HashAlgorithmName]::SHA256) -ieq $sha) {
                $selected = $sha
                break
            }
        } finally { $chain.Dispose(); $cert.Dispose() }
    }
    if (-not $selected) { throw 'No eligible offline public OS root; cannot attest positive membership' }
    Write-Host 'PASS: Windows system X.509 self-root policy accepted; chain_elements=1 downloads=off revocation=off TLS=not_tested'
    $env:NV_PUBLIC_ROOT_DER = [Convert]::ToBase64String($before.candidates[$selected])
    $env:NV_PUBLIC_ROOT_SHA256 = $selected
    $env:NV_DENY_UNAVAILABLE = if ($before.stores.Values -contains 'missing') { 'yes' } else { 'no' }
    $case = 'core::mitm::trust::readonly_member_acceptance::windows_public_root_membership_is_not_verified_trust'
    $lines = @(& $exe --exact $case --show-output --color never --format pretty)
    $exitCode = $LASTEXITCODE
    $lines | Write-Host
    if ($exitCode -ne 0 -or $lines -notcontains "test $case ... ok" -or
        -not ($lines -match '^test result: ok\. 1 passed; 0 failed; 0 ignored;') -or
        -not ($lines -match '^PASS: native_reads=3/3 system_root=present assessment=(present_unverified|unknown) promoted_to_verified=0$')) {
        throw 'Missing exact native positive-membership proof'
    }
} finally {
    $env:NV_PUBLIC_ROOT_DER = $null
    $env:NV_PUBLIC_ROOT_SHA256 = $null
    $env:NV_DENY_UNAVAILABLE = $null
    $after = Get-PublicState $false
    foreach ($key in $before.stores.Keys) {
        if (-not $after.stores.ContainsKey($key) -or $before.stores[$key] -cne $after.stores[$key]) {
            throw "Public membership changed in $key"
        }
    }
    $missing = @($before.stores.Values | Where-Object { $_ -eq 'missing' }).Count
    Write-Host "PASS: public Root/Disallowed snapshots unchanged=4/4 missing_stores=$missing inventory_logged=false"
}
