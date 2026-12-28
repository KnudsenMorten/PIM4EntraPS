<#
.SYNOPSIS
    DATA-PIM-008 (b) -- PIM's own CRX3 packer for the PIM Activator, signing through Key Vault: the extension's signing key
    is a NON-EXPORTABLE Key Vault key and never a .pem on disk. .NET only, no module, no browser. ASCII; PS 5.1 + 7
    (Invoke-PimActivatorKeyImport, the one-time import of the older PEM, needs PowerShell 7: it reads that PEM once).

.DESCRIPTION
    THE CRX3 FORMAT (Chromium components/crx_file/crx3.proto, crx_creator.cc):
        "Cr24" | uint32 LE 3 | uint32 LE header_size | CrxFileHeader (protobuf) | the ZIP archive
      CrxFileHeader    { repeated AsymmetricKeyProof sha256_with_rsa = 2; bytes signed_header_data = 10000; }
      AsymmetricKeyProof { bytes public_key = 1 (DER SubjectPublicKeyInfo); bytes signature = 2; }
      SignedData       { bytes crx_id = 1; }   crx_id = the first 16 bytes of SHA-256(public_key)
      The signature is RSASSA-PKCS1-v1_5 / SHA-256 over
        "CRX3 SignedData" 0x00 | uint32 LE size(signed_header_data) | signed_header_data | the ZIP archive
      which is exactly Key Vault's RS256 over the SHA-256 digest of those bytes -- so the signature comes from the
      existing Key Vault sign helper (engine/msp/PIM-BaselinePublish.ps1 Invoke-PimBaselineKeyVaultSign: refuses an
      EXPORTABLE key, a key without 'sign', under 2048 bits, and verifies the signature against the key's public half).
      The extension id is the crx_id as 32 letters a..p -- it depends ONLY on the public key, so an IMPORTED key keeps the id.

      ConvertTo-PimCrxVarint / New-PimCrxField     PURE. protobuf varint / length-delimited field
      ConvertTo-PimCrxSpki / ConvertFrom-PimCrxSpki  PURE. RSA n,e <-> DER SubjectPublicKeyInfo
      Get-PimCrxIdFromSpki                          PURE. the extension id of a public key
      New-PimCrx3SignedHeaderData / Get-PimCrx3SignedPayload / New-PimCrx3Header / New-PimCrx3Bytes / Read-PimCrx3
      Test-PimCrx3Signature                         PURE. every proof's signature checks against its own public key
      New-PimCrx3ZipFromDirectory                   the ZIP of an extension folder (deterministic order + time)
      Get-PimCrx3KeyVaultPublicKey                  GET the Key Vault key: refused unless RSA, 'sign', non-exportable, >= 2048
      New-PimCrx3FromDirectory                      zip -> sign through Key Vault -> verify -> write the .crx
      Invoke-PimActivatorKeyImport                  the ONE-TIME import of the older PEM, and its later, separate delete
                                                    (internal\ops\scripts\activator-key-import.ps1)
#>
#Requires -Version 5.1
Set-StrictMode -Off

if ($PSScriptRoot -and -not (Get-Command Invoke-PimBaselineKeyVaultSign -ErrorAction SilentlyContinue)) {
    # FILE scope (a dot-source inside a function vanishes when it returns). The existing Key Vault sign helper.
    $__crxBp = Join-Path $PSScriptRoot '..\..\engine\msp\PIM-BaselinePublish.ps1'
    if (Test-Path -LiteralPath $__crxBp) { . $__crxBp }
}

$script:PimCrxRsaAlgId = [byte[]](0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00)

function ConvertTo-PimCrxVarint {
    <# PURE. A protobuf base-128 varint. #>
    param([Parameter(Mandatory)][uint64]$Value)
    $out = New-Object System.Collections.Generic.List[byte]
    $v = $Value
    do {
        $b = [byte]($v -band 0x7F)
        $v = [uint64]($v -shr 7)
        if ($v -ne 0) { $b = [byte]($b -bor 0x80) }
        $out.Add($b)
    } while ($v -ne 0)
    return , $out.ToArray()
}

function New-PimCrxField {
    <# PURE. A length-delimited protobuf field (wire type 2): varint(field << 3 | 2) | varint(length) | bytes. #>
    param([Parameter(Mandatory)][int]$FieldNumber, [Parameter(Mandatory)][AllowEmptyCollection()][byte[]]$Bytes)
    $tag = ConvertTo-PimCrxVarint -Value ([uint64]$FieldNumber * 8 + 2)
    $len = ConvertTo-PimCrxVarint -Value ([uint64]$Bytes.Length)
    return , ([byte[]]($tag + $len + $Bytes))
}

function ConvertTo-PimCrxUInt32LE {
    param([Parameter(Mandatory)][uint32]$Value)
    return , ([byte[]]@([byte]($Value -band 0xFF), [byte](($Value -shr 8) -band 0xFF), [byte](($Value -shr 16) -band 0xFF), [byte](($Value -shr 24) -band 0xFF)))
}

function New-PimCrxDer {
    <# PURE. One DER TLV (definite length). #>
    param([Parameter(Mandatory)][byte]$Tag, [Parameter(Mandatory)][AllowEmptyCollection()][byte[]]$Content)
    $n = $Content.Length
    if ($n -lt 0x80) { $len = [byte[]]@([byte]$n) }
    elseif ($n -le 0xFF) { $len = [byte[]]@(0x81, [byte]$n) }
    elseif ($n -le 0xFFFF) { $len = [byte[]]@(0x82, [byte]($n -shr 8), [byte]($n -band 0xFF)) }
    else { $len = [byte[]]@(0x83, [byte]($n -shr 16), [byte](($n -shr 8) -band 0xFF), [byte]($n -band 0xFF)) }
    return , ([byte[]](@($Tag) + $len + $Content))
}

function Get-PimCrxUnsigned {
    param([Parameter(Mandatory)][byte[]]$Bytes)
    $i = 0; while ($i -lt ($Bytes.Length - 1) -and $Bytes[$i] -eq 0) { $i++ }
    if ($i -eq 0) { return , $Bytes }
    $o = New-Object byte[] ($Bytes.Length - $i); [Array]::Copy($Bytes, $i, $o, 0, $o.Length); return , $o
}

function ConvertTo-PimCrxSpki {
    <# PURE. RSA public key (big-endian n, e) -> DER SubjectPublicKeyInfo, the form the CRX header and manifest "key" carry. #>
    param([Parameter(Mandatory)][byte[]]$Modulus, [Parameter(Mandatory)][byte[]]$Exponent)
    $int = {
        param([byte[]]$b)
        $u = Get-PimCrxUnsigned -Bytes $b
        if ($u[0] -band 0x80) { $u = [byte[]](@([byte]0) + $u) }
        New-PimCrxDer -Tag 0x02 -Content $u
    }
    $rsaPub = New-PimCrxDer -Tag 0x30 -Content ([byte[]]((& $int $Modulus) + (& $int $Exponent)))
    $bits = New-PimCrxDer -Tag 0x03 -Content ([byte[]](@([byte]0) + $rsaPub))
    return , (New-PimCrxDer -Tag 0x30 -Content ([byte[]]($script:PimCrxRsaAlgId + $bits)))
}

function Read-PimCrxDer {
    # PURE. One TLV at $Bytes[$Offset] -> @{ tag; start (content); length; next }
    param([Parameter(Mandatory)][byte[]]$Bytes, [Parameter(Mandatory)][int]$Offset)
    if ($Offset + 2 -gt $Bytes.Length) { throw 'DER: truncated' }
    $tag = $Bytes[$Offset]; $l = [int]$Bytes[$Offset + 1]; $p = $Offset + 2
    if ($l -band 0x80) {
        $nb = $l -band 0x7F; if ($nb -lt 1 -or $nb -gt 3) { throw 'DER: unsupported length' }
        $l = 0; for ($k = 0; $k -lt $nb; $k++) { $l = ($l * 256) + $Bytes[$p + $k] }; $p += $nb
    }
    if ($p + $l -gt $Bytes.Length) { throw 'DER: length beyond the data' }
    return @{ tag = $tag; start = $p; length = $l; next = $p + $l }
}

function ConvertFrom-PimCrxSpki {
    <# PURE. DER SubjectPublicKeyInfo (RSA) -> @{ n; e } (unsigned big-endian). Refused: not RSA, trailing bytes. #>
    param([Parameter(Mandatory)][byte[]]$Spki)
    $outer = Read-PimCrxDer -Bytes $Spki -Offset 0
    if ($outer.tag -ne 0x30 -or $outer.next -ne $Spki.Length) { throw 'not a SubjectPublicKeyInfo' }
    $alg = Read-PimCrxDer -Bytes $Spki -Offset $outer.start
    $algBytes = New-Object byte[] ($alg.next - $outer.start); [Array]::Copy($Spki, $outer.start, $algBytes, 0, $algBytes.Length)
    if ([Convert]::ToBase64String($algBytes) -ne [Convert]::ToBase64String($script:PimCrxRsaAlgId)) { throw 'the public key is not RSA' }
    $bit = Read-PimCrxDer -Bytes $Spki -Offset $alg.next
    if ($bit.tag -ne 0x03 -or $Spki[$bit.start] -ne 0) { throw 'not a BIT STRING key' }
    $seq = Read-PimCrxDer -Bytes $Spki -Offset ($bit.start + 1)
    $ni = Read-PimCrxDer -Bytes $Spki -Offset $seq.start
    $ei = Read-PimCrxDer -Bytes $Spki -Offset $ni.next
    $n = New-Object byte[] $ni.length; [Array]::Copy($Spki, $ni.start, $n, 0, $ni.length)
    $e = New-Object byte[] $ei.length; [Array]::Copy($Spki, $ei.start, $e, 0, $ei.length)
    return @{ n = (Get-PimCrxUnsigned -Bytes $n); e = (Get-PimCrxUnsigned -Bytes $e) }
}

function New-PimCrxRsaPublic {
    param([Parameter(Mandatory)][byte[]]$Spki)
    $k = ConvertFrom-PimCrxSpki -Spki $Spki
    $p = New-Object System.Security.Cryptography.RSAParameters
    $p.Modulus = $k.n; $p.Exponent = $k.e
    $rsa = [System.Security.Cryptography.RSA]::Create(); $rsa.ImportParameters($p)
    return $rsa
}

function Get-PimCrxIdBytes {
    param([Parameter(Mandatory)][byte[]]$Spki)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $h = $sha.ComputeHash($Spki) } finally { $sha.Dispose() }
    $o = New-Object byte[] 16; [Array]::Copy($h, 0, $o, 0, 16); return , $o
}

function Get-PimCrxIdFromSpki {
    <# PURE. The Chromium extension id: the first 16 bytes of SHA-256(SubjectPublicKeyInfo), each nibble as 'a'..'p'. #>
    param([Parameter(Mandatory)][byte[]]$Spki)
    $sb = New-Object System.Text.StringBuilder
    foreach ($b in (Get-PimCrxIdBytes -Spki $Spki)) { [void]$sb.Append([char](97 + (($b -shr 4) -band 0xF))); [void]$sb.Append([char](97 + ($b -band 0xF))) }
    return $sb.ToString()
}

function New-PimCrx3SignedHeaderData {
    <# PURE. SignedData { crx_id = 1 } for the public key. #>
    param([Parameter(Mandatory)][byte[]]$Spki)
    return , (New-PimCrxField -FieldNumber 1 -Bytes (Get-PimCrxIdBytes -Spki $Spki))
}

function Get-PimCrx3SignedPayload {
    <# PURE. The bytes the signature covers: "CRX3 SignedData" 0x00 | uint32 LE size | signed_header_data | zip. #>
    param([Parameter(Mandatory)][byte[]]$SignedHeaderData, [Parameter(Mandatory)][byte[]]$ZipBytes)
    $ms = New-Object System.IO.MemoryStream
    $pre = [Text.Encoding]::ASCII.GetBytes('CRX3 SignedData')
    $ms.Write($pre, 0, $pre.Length); $ms.WriteByte(0)
    $l = ConvertTo-PimCrxUInt32LE -Value ([uint32]$SignedHeaderData.Length); $ms.Write($l, 0, 4)
    $ms.Write($SignedHeaderData, 0, $SignedHeaderData.Length)
    $ms.Write($ZipBytes, 0, $ZipBytes.Length)
    return , $ms.ToArray()
}

function New-PimCrx3Header {
    <# PURE. CrxFileHeader { sha256_with_rsa = 2 { public_key = 1; signature = 2 }; signed_header_data = 10000 }. #>
    param([Parameter(Mandatory)][byte[]]$Spki, [Parameter(Mandatory)][byte[]]$Signature, [Parameter(Mandatory)][byte[]]$SignedHeaderData)
    $proof = [byte[]]((New-PimCrxField -FieldNumber 1 -Bytes $Spki) + (New-PimCrxField -FieldNumber 2 -Bytes $Signature))
    return , ([byte[]]((New-PimCrxField -FieldNumber 2 -Bytes $proof) + (New-PimCrxField -FieldNumber 10000 -Bytes $SignedHeaderData)))
}

function New-PimCrx3Bytes {
    <#
      The CRX3 file for -ZipBytes, signed by -Signer (param([byte[]]$Data) -> the RS256 signature over $Data). The signature
      is VERIFIED against -Spki before anything is returned; a signature that does not verify is never packed.
    #>
    param([Parameter(Mandatory)][byte[]]$ZipBytes, [Parameter(Mandatory)][byte[]]$Spki, [Parameter(Mandatory)][scriptblock]$Signer)
    $shd = New-PimCrx3SignedHeaderData -Spki $Spki
    $payload = Get-PimCrx3SignedPayload -SignedHeaderData $shd -ZipBytes $ZipBytes
    $sig = [byte[]](& $Signer $payload)
    if (-not $sig -or $sig.Length -lt 256) { throw 'CRX3: the signer returned no RSA-2048+ signature' }
    $rsa = New-PimCrxRsaPublic -Spki $Spki
    try { $ok = $rsa.VerifyData($payload, $sig, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1) } finally { $rsa.Dispose() }
    if (-not $ok) { throw 'CRX3: the signature does NOT verify against the public key -- nothing is packed' }
    $hdr = New-PimCrx3Header -Spki $Spki -Signature $sig -SignedHeaderData $shd
    $ms = New-Object System.IO.MemoryStream
    $m = [Text.Encoding]::ASCII.GetBytes('Cr24'); $ms.Write($m, 0, 4)
    $v = ConvertTo-PimCrxUInt32LE -Value 3; $ms.Write($v, 0, 4)
    $hl = ConvertTo-PimCrxUInt32LE -Value ([uint32]$hdr.Length); $ms.Write($hl, 0, 4)
    $ms.Write($hdr, 0, $hdr.Length); $ms.Write($ZipBytes, 0, $ZipBytes.Length)
    return , $ms.ToArray()
}

function Read-PimCrxVarintAt {
    param([byte[]]$Bytes, [int]$Offset, [int]$End)
    $val = [uint64]0; $shift = 0; $i = $Offset
    while ($true) {
        if ($i -ge $End) { throw 'CRX3: truncated varint' }
        $x = $Bytes[$i]; $i++
        $val = $val + ([uint64]($x -band 0x7F) * [uint64][Math]::Pow(2, $shift))
        if (($x -band 0x80) -eq 0) { break }
        $shift += 7; if ($shift -gt 56) { throw 'CRX3: varint too long' }
    }
    return @{ value = $val; next = $i }
}

function Read-PimCrxFields {
    # PURE. The length-delimited fields of one protobuf message: @( @{ field; bytes } ). Any other wire type is refused.
    param([byte[]]$Bytes, [int]$Start, [int]$End)
    $out = [System.Collections.Generic.List[object]]::new()
    $i = $Start
    while ($i -lt $End) {
        $t = Read-PimCrxVarintAt -Bytes $Bytes -Offset $i -End $End
        if (($t.value -band 7) -ne 2) { throw "CRX3: wire type $($t.value -band 7) is not expected in the header" }
        $l = Read-PimCrxVarintAt -Bytes $Bytes -Offset $t.next -End $End
        $s = [int]$l.next; $n = [int]$l.value
        if ($s + $n -gt $End) { throw 'CRX3: a field runs past its message' }
        $b = New-Object byte[] $n; [Array]::Copy($Bytes, $s, $b, 0, $n)
        $out.Add(@{ field = [int]($t.value -shr 3); bytes = $b })
        $i = $s + $n
    }
    return , $out.ToArray()
}

function Read-PimCrx3 {
    <# PURE. Parse a CRX3 file -> @{ version; headerLength; proofs = @(@{ publicKey; signature }); signedHeaderData; crxIdBytes; zip }. #>
    param([Parameter(Mandatory)][byte[]]$Bytes)
    if ($Bytes.Length -lt 12 -or [Text.Encoding]::ASCII.GetString($Bytes, 0, 4) -ne 'Cr24') { throw 'CRX3: no Cr24 magic' }
    $ver = [BitConverter]::ToUInt32($Bytes, 4); if ($ver -ne 3) { throw "CRX3: version $ver" }
    $hl = [int][BitConverter]::ToUInt32($Bytes, 8); $end = 12 + $hl
    if ($end -gt $Bytes.Length) { throw 'CRX3: header runs past the file' }
    $proofs = [System.Collections.Generic.List[object]]::new(); $shd = $null
    foreach ($f in (Read-PimCrxFields -Bytes $Bytes -Start 12 -End $end)) {
        if ($f.field -eq 2) {
            $pk = $null; $sg = $null
            foreach ($g in (Read-PimCrxFields -Bytes $f.bytes -Start 0 -End $f.bytes.Length)) { if ($g.field -eq 1) { $pk = $g.bytes } elseif ($g.field -eq 2) { $sg = $g.bytes } }
            $proofs.Add(@{ publicKey = $pk; signature = $sg })
        } elseif ($f.field -eq 10000) { $shd = $f.bytes }
    }
    $crxId = $null
    if ($shd) { foreach ($g in (Read-PimCrxFields -Bytes $shd -Start 0 -End $shd.Length)) { if ($g.field -eq 1) { $crxId = $g.bytes } } }
    $zip = New-Object byte[] ($Bytes.Length - $end); [Array]::Copy($Bytes, $end, $zip, 0, $zip.Length)
    return @{ version = $ver; headerLength = $hl; proofs = @($proofs.ToArray()); signedHeaderData = $shd; crxIdBytes = $crxId; zip = $zip }
}

function Test-PimCrx3Signature {
    <#
      PURE. @{ ok; reason; extensionId }: ONE sha256_with_rsa proof whose public key's crx_id IS the signed crx_id and whose
      signature checks over the signed payload. -ExpectedSpki: the proof must also carry exactly that public key.
    #>
    param([Parameter(Mandatory)][byte[]]$Bytes, [byte[]]$ExpectedSpki)
    $out = @{ ok = $false; reason = ''; extensionId = '' }
    try { $c = Read-PimCrx3 -Bytes $Bytes } catch { $out.reason = "$($_.Exception.Message)"; return $out }
    if (@($c.proofs).Count -ne 1) { $out.reason = "CRX3: $(@($c.proofs).Count) RSA proofs (exactly one expected)"; return $out }
    $p = $c.proofs[0]
    if (-not $p.publicKey -or -not $p.signature -or -not $c.signedHeaderData -or -not $c.crxIdBytes) { $out.reason = 'CRX3: a proof part or the signed header data is missing'; return $out }
    if ([Convert]::ToBase64String($c.crxIdBytes) -ne [Convert]::ToBase64String((Get-PimCrxIdBytes -Spki $p.publicKey))) { $out.reason = 'CRX3: the signed crx_id is not the id of the proof''s key'; return $out }
    if ($ExpectedSpki -and [Convert]::ToBase64String($p.publicKey) -ne [Convert]::ToBase64String($ExpectedSpki)) { $out.reason = 'CRX3: the proof carries another public key'; return $out }
    $payload = Get-PimCrx3SignedPayload -SignedHeaderData $c.signedHeaderData -ZipBytes $c.zip
    try {
        $rsa = New-PimCrxRsaPublic -Spki $p.publicKey
        try { $ok = $rsa.VerifyData($payload, $p.signature, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1) } finally { $rsa.Dispose() }
    } catch { $out.reason = "CRX3: $($_.Exception.Message)"; return $out }
    if (-not $ok) { $out.reason = 'CRX3: the signature does not verify'; return $out }
    $out.ok = $true; $out.extensionId = Get-PimCrxIdFromSpki -Spki $p.publicKey
    return $out
}

function New-PimCrx3ZipFromDirectory {
    <# The ZIP of an extension folder: every file except hidden ('.'-names) and *.crx, '/' paths, ordinal order, one fixed time. #>
    param([Parameter(Mandatory)][string]$SourceDir)
    try { Add-Type -AssemblyName System.IO.Compression -ErrorAction Stop } catch { }
    $root = [IO.Path]::GetFullPath($SourceDir).TrimEnd('\', '/')
    $files = @(Get-ChildItem -LiteralPath $root -Recurse -File -Force | ForEach-Object {
        $rel = $_.FullName.Substring($root.Length + 1).Replace('\', '/')
        if (@($rel -split '/' | Where-Object { $_.StartsWith('.') }).Count -or $rel -match '(?i)\.crx$') { return }
        [pscustomobject]@{ rel = $rel; full = $_.FullName }
    })
    [string[]]$keys = @($files | ForEach-Object { $_.rel }); [Array]::Sort($keys, [StringComparer]::Ordinal)
    $ms = New-Object System.IO.MemoryStream
    $za = New-Object System.IO.Compression.ZipArchive($ms, [System.IO.Compression.ZipArchiveMode]::Create, $true)
    try {
        foreach ($k in $keys) {
            $f = @($files | Where-Object { $_.rel -ceq $k })[0]
            $e = $za.CreateEntry($k, [System.IO.Compression.CompressionLevel]::Optimal)
            $e.LastWriteTime = [DateTimeOffset]::new(2020, 1, 1, 0, 0, 0, [TimeSpan]::Zero)
            $bytes = [IO.File]::ReadAllBytes($f.full)
            $s = $e.Open(); try { $s.Write($bytes, 0, $bytes.Length) } finally { $s.Dispose() }
        }
    } finally { $za.Dispose() }
    return , $ms.ToArray()
}

function Get-PimCrx3KeyVaultPublicKey {
    <#
      GET the Key Vault signing key -KeyId -> @{ kid; spki; extensionId; recoveryLevel }. REFUSED (throws): not RSA, no 'sign', EXPORTABLE,
      under 2048 bits, a kid without a version. -Rest: param($Method, $Uri, $Body) (default: the baseline signer's Key Vault call).
    #>
    param([Parameter(Mandatory)][string]$KeyId, [scriptblock]$Rest)
    if (-not $Rest) { $Rest = { param($Method, $Uri, $Body) Invoke-PimBaselineKeyVaultRest -Method $Method -Uri $Uri -Body $Body } }
    $url = "$KeyId".Trim().TrimEnd('/')
    if ($url -notmatch '^https://[a-z0-9-]{3,24}\.vault\.(azure\.net|azure\.cn|usgovcloudapi\.net)/keys/[A-Za-z0-9-]{1,127}(/[0-9a-fA-F]{32})?$') { throw "'$KeyId' is not a Key Vault key id (https://<vault>.vault.azure.net/keys/<name>)" }
    $k = & $Rest 'GET' ($url + '?api-version=7.4') $null
    if ($null -eq $k -or $null -eq $k.key) { throw "Key Vault returned no key for $url" }
    if ("$($k.key.kty)" -notmatch '^RSA(-HSM)?$') { throw "signing key $url is '$($k.key.kty)' -- REFUSED (RSA only)" }
    if (@($k.key.key_ops) -notcontains 'sign') { throw "signing key $url does not permit 'sign'" }
    $att = $k.attributes
    if ($null -eq $att -or -not $att.PSObject.Properties['exportable'] -or [bool]$att.exportable) { throw "signing key $url is EXPORTABLE or does not say it is not -- REFUSED (the private key must never leave the vault)" }
    $kid = "$($k.key.kid)".Trim()
    if ($kid -notmatch '/[0-9a-fA-F]{32}$') { throw "Key Vault returned kid '$kid' without a version" }
    $n = Get-PimCrxUnsigned -Bytes (ConvertFrom-PimBaselineB64 -Value "$($k.key.n)")
    $e = Get-PimCrxUnsigned -Bytes (ConvertFrom-PimBaselineB64 -Value "$($k.key.e)")
    if ($n.Length * 8 -lt 2048) { throw "signing key $url is $($n.Length * 8) bits -- REFUSED (2048 minimum)" }
    $spki = ConvertTo-PimCrxSpki -Modulus $n -Exponent $e
    return @{ kid = $kid; spki = $spki; extensionId = (Get-PimCrxIdFromSpki -Spki $spki); recoveryLevel = "$($att.recoveryLevel)" }
}

function New-PimCrx3FromDirectory {
    <#
      Pack -SourceDir into -OutFile, signed by the Key Vault key -KeyId (no key on this host). -ExpectedExtensionId: refused
      BEFORE signing when the key gives another id (the wrong-key CRX that bricked the update path, 2026-06-10). The CRX is
      read back and its signature checked before it is written. Returns @{ path; extensionId; size }.
    #>
    param([Parameter(Mandatory)][string]$SourceDir, [Parameter(Mandatory)][string]$OutFile, [Parameter(Mandatory)][string]$KeyId,
          [string]$ExpectedExtensionId, [scriptblock]$Rest)
    $pub = Get-PimCrx3KeyVaultPublicKey -KeyId $KeyId -Rest $Rest
    if ("$ExpectedExtensionId".Trim() -and $pub.extensionId -ne "$ExpectedExtensionId".Trim()) {
        throw "WRONG SIGNING KEY -- the Key Vault key $KeyId gives the extension id '$($pub.extensionId)', not '$ExpectedExtensionId'. Nothing packed."
    }
    $zip = New-PimCrx3ZipFromDirectory -SourceDir $SourceDir
    $kid = $pub.kid
    $signer = { param([byte[]]$Data) (Invoke-PimBaselineKeyVaultSign -KeyId $kid -PayloadBytes $Data -Rest $Rest).signatureBytes }
    $crx = New-PimCrx3Bytes -ZipBytes $zip -Spki $pub.spki -Signer $signer
    $chk = Test-PimCrx3Signature -Bytes $crx -ExpectedSpki $pub.spki
    if (-not $chk.ok) { throw "the packed CRX does not check: $($chk.reason)" }
    [IO.File]::WriteAllBytes($OutFile, $crx)
    return @{ path = $OutFile; extensionId = $chk.extensionId; size = $crx.Length }
}

function Test-PimCrxKeyAbsent {
    <# PURE. Is this Key Vault failure "there is no such key" (HTTP 404), and not a refusal, an outage or a sign-in failure? #>
    param([Parameter(Mandatory)]$ErrorRecord)
    $code = 0
    try { $code = [int]$ErrorRecord.Exception.Response.StatusCode } catch { $code = 0 }
    if ($code) { return ($code -eq 404) }
    return ("$($ErrorRecord.Exception.Message)" -match '\bHTTP 404\b')
}

function Invoke-PimActivatorKeyImport {
    <#
      The ONE-TIME move of the Activator's signing key from a .pem on the build host into Key Vault (DATA-PIM-008 (b)), in
      TWO separate runs, so signing never stops:
        (neither switch)  plan only: the PEM's extension id is checked, Key Vault is not called;
        -Apply            import + prove. The PEM is ALWAYS KEPT;
        -DestroyPem       prove again, then delete the PEM. Never imports. Refused together with -Apply.
      What each run does:
        1. the PEM's public key must give -ExpectedExtensionId (else NOTHING is imported or deleted);
        2. -Apply: -KeyId is read first. No such key = import it NON-EXPORTABLE (attributes.exportable = false, key_ops sign +
           verify); the same key is already there = nothing is imported; ANOTHER key is there, or the read fails for any other
           reason = refused (an import would put a new version on somebody else's key);
        3. READ BACK: the vault's key is non-exportable and is the PEM's public key (same modulus, same extension id);
        4. a REAL pack: -SourceDir through the packer the release uses (New-PimCrx3FromDirectory), signed by Key Vault,
           written to -ProofCrxPath, read back from disk and checked with the PEM's OWN public key;
        5. -DestroyPem: the build host's record -KeyIdRecordPath (what Update-PimActivator-Extension.ps1 reads) must name this
           key -- otherwise the next pack would look for the deleted PEM (and the Test channel would make a NEW key, a new id);
        6. -DestroyPem, only when EVERY check passed: overwrite the PEM with random bytes, delete it, prove it is gone, and log
           where it was destroyed (-LogPath). Any failed check = the PEM is NOT deleted (the reason is returned).
      Returns @{ ok; mode; imported; alreadyImported; destroyed; extensionId; checks (ordered name -> bool); reason; log;
                 proofCrx; recoveryLevel }.
      -Rest: param($Method, $Uri, $Body) for every Key Vault call (test seam; default the baseline signer's Key Vault call).
      PowerShell 7 only (RSA.ImportFromPem).
    #>
    param([Parameter(Mandatory)][string]$PemPath, [Parameter(Mandatory)][string]$KeyId, [Parameter(Mandatory)][string]$ExpectedExtensionId,
          [Parameter(Mandatory)][string]$SourceDir, [Parameter(Mandatory)][string]$LogPath, [string]$ProofCrxPath, [string]$KeyIdRecordPath,
          [switch]$Apply, [switch]$DestroyPem, [scriptblock]$Rest)
    if (-not $Rest) { $Rest = { param($Method, $Uri, $Body) Invoke-PimBaselineKeyVaultRest -Method $Method -Uri $Uri -Body $Body } }
    $mode = if ($DestroyPem) { 'destroy' } elseif ($Apply) { 'import' } else { 'plan' }
    $res = @{ ok = $false; mode = $mode; imported = $false; alreadyImported = $false; destroyed = $false; extensionId = ''; checks = [ordered]@{}; reason = ''; log = ''; proofCrx = ''; recoveryLevel = '' }
    if ($Apply -and $DestroyPem) { $res.reason = '-Apply and -DestroyPem are two separate runs: import and prove first, delete the PEM later -- nothing done'; return $res }
    $url = "$KeyId".Trim().TrimEnd('/')
    if ($url -notmatch '^https://[a-z0-9-]{3,24}\.vault\.(azure\.net|azure\.cn|usgovcloudapi\.net)/keys/[A-Za-z0-9-]{1,127}$') { $res.reason = "'$KeyId' is not a versionless Key Vault key id"; return $res }
    if (-not [System.Security.Cryptography.RSA].GetMethod('ImportFromPem')) { $res.reason = 'the import needs PowerShell 7 (RSA.ImportFromPem)'; return $res }
    if (-not (Test-Path -LiteralPath $PemPath)) { $res.reason = "the PEM $PemPath is not there"; return $res }
    $rsa = [System.Security.Cryptography.RSA]::Create()
    $proofFile = "$ProofCrxPath".Trim(); $proofIsTemp = $false
    try {
        try { $rsa.ImportFromPem([IO.File]::ReadAllText($PemPath)) } catch { $res.reason = "the PEM is not an RSA private key: $($_.Exception.Message)"; return $res }
        $pubP = $rsa.ExportParameters($false)
        $pemSpki = ConvertTo-PimCrxSpki -Modulus $pubP.Modulus -Exponent $pubP.Exponent
        $res.extensionId = Get-PimCrxIdFromSpki -Spki $pemSpki
        $res.checks['pem-gives-expected-id'] = ($res.extensionId -eq "$ExpectedExtensionId".Trim())
        if (-not $res.checks['pem-gives-expected-id']) { $res.reason = "the PEM gives the extension id '$($res.extensionId)', not '$ExpectedExtensionId' -- nothing imported, nothing deleted"; return $res }
        if ($mode -eq 'plan') { $res.reason = 'plan only (-Apply imports and proves and keeps the PEM; -DestroyPem, a later run, deletes it)'; return $res }

        if ($mode -eq 'import') {
            # 2a. what is there now? Only a clear 404 means "import": a PUT on an existing name adds a VERSION to that key.
            $have = $null; $absent = $false
            try { $have = Get-PimCrx3KeyVaultPublicKey -KeyId $url -Rest $Rest }
            catch {
                $absent = Test-PimCrxKeyAbsent -ErrorRecord $_
                if (-not $absent) { $res.reason = "the Key Vault key could not be read, or is not usable: $($_.Exception.Message) -- nothing imported, the PEM is NOT deleted"; return $res }
            }
            if (-not $absent) {
                $res.alreadyImported = ([Convert]::ToBase64String($have.spki) -eq [Convert]::ToBase64String($pemSpki))
                if (-not $res.alreadyImported) { $res.reason = "$url already holds ANOTHER key (extension id $($have.extensionId)) -- nothing imported, the PEM is NOT deleted; use a new key name"; return $res }
            } else {
                # 2b. import -- the private parameters exist only in this call's memory and are cleared after it
                $pp = $rsa.ExportParameters($true)
                $b = { param([byte[]]$x) ConvertTo-PimBaselineB64Url -Bytes $x }
                $jwk = [ordered]@{ kty = 'RSA'; key_ops = @('sign', 'verify'); n = (& $b $pp.Modulus); e = (& $b $pp.Exponent); d = (& $b $pp.D); p = (& $b $pp.P); q = (& $b $pp.Q)
                                   dp = (& $b $pp.DP); dq = (& $b $pp.DQ); qi = (& $b $pp.InverseQ) }
                try { [void](& $Rest 'PUT' ($url + '?api-version=7.4') @{ key = $jwk; hsm = $false; attributes = @{ enabled = $true; exportable = $false }; tags = @{ purpose = 'PIM Activator CRX signing' } }) }
                catch { $res.reason = "the Key Vault import failed: $($_.Exception.Message) -- the PEM is NOT deleted"; return $res }
                finally {
                    foreach ($a in @($pp.D, $pp.P, $pp.Q, $pp.DP, $pp.DQ, $pp.InverseQ)) { if ($a) { [Array]::Clear($a, 0, $a.Length) } }
                    $jwk = $null; $pp = $null
                }
                $res.imported = $true
            }
        }

        # 3. read back (Get-PimCrx3KeyVaultPublicKey refuses an exportable key)
        $kv = $null
        try { $kv = Get-PimCrx3KeyVaultPublicKey -KeyId $url -Rest $Rest; $res.checks['vault-key-not-exportable'] = $true }
        catch { $res.checks['vault-key-not-exportable'] = $false; $res.reason = "read-back refused: $($_.Exception.Message) -- the PEM is NOT deleted"; return $res }
        $res.recoveryLevel = "$($kv.recoveryLevel)"
        $res.checks['vault-key-is-the-pem-key'] = ([Convert]::ToBase64String($kv.spki) -eq [Convert]::ToBase64String($pemSpki))
        $res.checks['vault-key-gives-same-id'] = ($kv.extensionId -eq $res.extensionId)

        # 4. a real pack through the release's own packer, read back from DISK and checked with the PEM's own public key
        $crxOk = $false; $crxId = ''; $crxKeyOk = $false
        try {
            if (-not $proofFile) { $proofFile = Join-Path ([IO.Path]::GetTempPath()) ("pim-activator-proof-{0}.crx" -f [guid]::NewGuid().ToString('N')); $proofIsTemp = $true }
            $proofFile = [IO.Path]::GetFullPath($proofFile)
            $proofDir = Split-Path -Parent $proofFile
            if ($proofDir -and -not (Test-Path -LiteralPath $proofDir)) { $null = New-Item -ItemType Directory -Force -Path $proofDir }
            if (Test-Path -LiteralPath $proofFile) { Remove-Item -LiteralPath $proofFile -Force }
            [void](New-PimCrx3FromDirectory -SourceDir $SourceDir -OutFile $proofFile -KeyId $url -ExpectedExtensionId $ExpectedExtensionId -Rest $Rest)
            $parsed = Read-PimCrx3 -Bytes ([IO.File]::ReadAllBytes($proofFile))
            $payload = Get-PimCrx3SignedPayload -SignedHeaderData $parsed.signedHeaderData -ZipBytes $parsed.zip
            $crxOk = $rsa.VerifyData($payload, [byte[]]$parsed.proofs[0].signature, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
            $crxId = Get-PimCrxIdFromSpki -Spki ([byte[]]$parsed.proofs[0].publicKey)
            $crxKeyOk = ([Convert]::ToBase64String([byte[]]$parsed.proofs[0].publicKey) -eq [Convert]::ToBase64String($pemSpki))
        } catch { $res.reason = "the proof pack through Key Vault failed: $($_.Exception.Message)" }
        $res.checks['test-crx-proof-key-is-the-pem-key'] = [bool]$crxKeyOk
        $res.checks['test-crx-verifies-with-pem-public-key'] = [bool]$crxOk
        $res.checks['test-crx-extension-id-unchanged'] = ($crxId -eq "$ExpectedExtensionId".Trim())
        if ($crxOk -and -not $proofIsTemp) { $res.proofCrx = $proofFile }

        # 5. the packer must already use this key
        if ($mode -eq 'destroy') {
            $rec = ''
            if ("$KeyIdRecordPath".Trim() -and (Test-Path -LiteralPath $KeyIdRecordPath)) { $rec = [IO.File]::ReadAllText($KeyIdRecordPath).Trim().TrimEnd('/') }
            $res.checks['packer-uses-the-vault-key'] = (($rec -replace '/[0-9a-fA-F]{32}$', '') -eq $url)
            if (-not $res.checks['packer-uses-the-vault-key'] -and -not $res.reason) { $res.reason = "the packer does not use $url yet: write that key id into '$KeyIdRecordPath' first (it holds '$rec')" }
        }

        $failed = @($res.checks.Keys | Where-Object { -not $res.checks[$_] })
        if ($failed.Count) { if (-not $res.reason) { $res.reason = "check(s) failed: $($failed -join ', ') -- the PEM is NOT deleted" } else { $res.reason += " (failed: $($failed -join ', ')) -- the PEM is NOT deleted" }; return $res }
    } finally {
        $rsa.Dispose()
        if ($proofIsTemp -and $proofFile -and (Test-Path -LiteralPath $proofFile)) { Remove-Item -LiteralPath $proofFile -Force -ErrorAction SilentlyContinue }
    }
    if ($mode -ne 'destroy') { $res.ok = $true; return $res }   # -Apply ends here: the PEM is kept

    # 6. -DestroyPem and EVERY check passed: overwrite, delete, prove it is gone, log where.
    $full = [IO.Path]::GetFullPath($PemPath)
    try {
        $logDir = Split-Path -Parent $LogPath   # first: a log that cannot be written stops the run before the delete
        if ($logDir -and -not (Test-Path -LiteralPath $logDir)) { $null = New-Item -ItemType Directory -Force -Path $logDir }
        [IO.File]::AppendAllText($LogPath, '')
        $len = (Get-Item -LiteralPath $full).Length
        $junk = New-Object byte[] ([Math]::Max(1, $len))
        $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create(); try { $rng.GetBytes($junk) } finally { $rng.Dispose() }
        $fs = [IO.File]::Open($full, [IO.FileMode]::Open, [IO.FileAccess]::Write, [IO.FileShare]::None)
        try { $fs.Write($junk, 0, $junk.Length); $fs.Flush($true) } finally { $fs.Dispose() }
        Remove-Item -LiteralPath $full -Force
    } catch { $res.checks['pem-gone'] = -not (Test-Path -LiteralPath $full); $res.reason = "deleting the PEM $full stopped: $($_.Exception.Message)"; return $res }
    $res.checks['pem-gone'] = -not (Test-Path -LiteralPath $full)
    if (-not $res.checks['pem-gone']) { $res.reason = "the PEM $full could not be deleted (it was overwritten)"; return $res }
    $res.destroyed = $true
    $line = "{0} destroyed {1} on {2} as {3}: overwritten ({4} bytes) and deleted; the key is {5} (non-exportable), extension id {6}, every check passed" -f `
        ([datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')), $full, [Environment]::MachineName, [Environment]::UserName, $len, $url, $res.extensionId
    [IO.File]::AppendAllText($LogPath, $line + [Environment]::NewLine)
    $res.log = $line; $res.ok = $true
    return $res
}
