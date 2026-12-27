# Limited to the exact certificate that signed the sparse installation.
function Set-SparseCertificateTrust($cert, $package) {
  $thumb = $cert.Thumbprint
  $people = "Cert:\LocalMachine\TrustedPeople\$thumb"
  $root = "Cert:\LocalMachine\Root\$thumb"
  if ((Test-Path -LiteralPath $people) -and !(Test-Path -LiteralPath $root)) { return }
  $apply = {
    param($data, $file)
    $ErrorActionPreference = 'Stop'
    $cert = [Security.Cryptography.X509Certificates.X509Certificate2]::new([Convert]::FromBase64String($data))
    $root = "Cert:\LocalMachine\Root\$($cert.Thumbprint)"
    $people = "Cert:\LocalMachine\TrustedPeople\$($cert.Thumbprint)"
    $existed = Test-Path -LiteralPath $people
    $store = [Security.Cryptography.X509Certificates.X509Store]::new('TrustedPeople','LocalMachine')
    try {
      $store.Open('ReadWrite')
      if (!$existed) { $store.Add($cert) }
      $sig = Get-AuthenticodeSignature -LiteralPath $file
      if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Thumbprint -ne $cert.Thumbprint) { throw 'Incorrect sparse signer' }
      if ((Test-Path -LiteralPath $root) -and !(Get-Item -LiteralPath $root).HasPrivateKey) {
        Remove-Item -LiteralPath $root -Force
        try {
          if ((Get-AuthenticodeSignature -LiteralPath $file).Status -ne 'Valid') { throw 'Sparse verification failed' }
        } catch {
          $old = [Security.Cryptography.X509Certificates.X509Store]::new('Root','LocalMachine')
          try { $old.Open('ReadWrite'); $old.Add($cert) } finally { $old.Close() }
          throw
        }
      }
    } catch {
      if (!$existed) { $store.Remove($cert) }
      throw
    } finally { $store.Close() }
  }
  $code = "& {" + $apply.ToString() + "} '" + [Convert]::ToBase64String($cert.RawData) + "' '" + $package.Replace("'","''") + "'"
  $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($code))
  $proc = Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -ArgumentList '-NoProfile','-EncodedCommand',$encoded -Verb RunAs -Wait -PassThru
  if ($proc.ExitCode -ne 0) { throw 'Sparse certificate migration failed' }
}
