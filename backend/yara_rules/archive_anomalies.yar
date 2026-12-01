rule Batch_Destructive_Or_Downloader {
    meta:
        description = "Batch script invokes PowerShell downloaders or disables defender/shadow copies"
        severity = "HIGH"
        author = "PIXELGUARD"
    strings:
        $vss = "vssadmin delete shadows" nocase
        $cert = "certutil -urlcache" nocase
        $bits = "bitsadmin /transfer" nocase
        $ps = "powershell" nocase
        $iwr = "Invoke-WebRequest" nocase
    condition:
        $vss or $cert or $bits or ($ps and $iwr)
}
