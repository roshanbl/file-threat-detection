rule Script_Encoded_PowerShell {
    meta:
        description = "Detects encoded PowerShell execution and bypass flags"
        severity = "HIGH"
        author = "PIXELGUARD"
    strings:
        $enc1 = "-EncodedCommand" nocase
        $enc2 = "-enc " nocase
        $byp = "Bypass" nocase
        $hid = "-WindowStyle Hidden" nocase
        $iex = "Invoke-Expression" nocase
        $dl = "DownloadString" nocase
    condition:
        ($enc1 or $enc2) and ($byp or $hid or $iex) or ($iex and $dl)
}

rule Script_JS_Obfuscated_Eval {
    meta:
        description = "Detects obfuscated JavaScript dynamic execution patterns"
        severity = "MEDIUM"
        author = "PIXELGUARD"
    strings:
        $eval = "eval(" nocase
        $func = "new Function(" nocase
        $atob = "atob(" nocase
        $fromcc = "fromCharCode" nocase
        $wsh = "WScript.Shell" nocase
        $ax = "ActiveXObject" nocase
    condition:
        ($wsh or $ax) and ($eval or $func) or (($eval or $func) and $atob and $fromcc)
}

rule Script_Python_Reverse_Or_Exec {
    meta:
        description = "Detects Python dynamic payload decoding combined with OS/socket execution"
        severity = "MEDIUM"
        author = "PIXELGUARD"
    strings:
        $b64 = "b64decode"
        $exec = "exec("
        $subp = "subprocess."
        $sock = "socket.socket"
    condition:
        ($b64 and $exec) and ($subp or $sock)
}
