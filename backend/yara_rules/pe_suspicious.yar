rule PE_Process_Injection_APIs {
    meta:
        description = "PE binary references classic process injection APIs"
        severity = "HIGH"
        author = "PIXELGUARD"
    strings:
        $mz = { 4D 5A }
        $va = "VirtualAllocEx" ascii wide
        $wp = "WriteProcessMemory" ascii wide
        $cr = "CreateRemoteThread" ascii wide
        $nt = "NtUnmapViewOfSection" ascii wide
    condition:
        $mz at 0 and 2 of ($va, $wp, $cr, $nt)
}

rule PE_Suspicious_Command_Exec {
    meta:
        description = "PE binary references shell execution and network download indicators"
        severity = "MEDIUM"
        author = "PIXELGUARD"
    strings:
        $mz = { 4D 5A }
        $we = "WinExec" ascii wide
        $se = "ShellExecute" ascii wide
        $ur = "URLDownloadToFile" ascii wide
    condition:
        $mz at 0 and $ur and ($we or $se)
}
