rule EICAR_Test_File {
    meta:
        description = "Detects the official EICAR standard antivirus test string"
        severity = "CRITICAL"
        author = "PIXELGUARD"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}
