rule Windows_Defender_tamper_script_review : windows hunt {
    meta:
        description = "Possible Defender configuration tampering; administrative scripts may match"
        reference = "https://attack.mitre.org/techniques/T1562/001/"
        date = "2026-12-09"
        confidence = "medium"
        status = "experimental"
        attack = "T1562.001"
    strings:
        $cmd = "Set-MpPreference" ascii wide nocase
        $a = "DisableRealtimeMonitoring" ascii wide nocase
        $b = "DisableBehaviorMonitoring" ascii wide nocase
        $c = "DisableIOAVProtection" ascii wide nocase
        $d = "ExclusionPath" ascii wide nocase
    condition:
        filesize < 2MB and $cmd and 2 of ($a,$b,$c,$d)
}

rule Windows_Suspicious_driver_control_PE : windows hunt {
    meta:
        description = "Kernel-driver control and process termination imports; dual-use triage"
        reference = "https://attack.mitre.org/techniques/T1562/001/"
        date = "2026-12-09"
        confidence = "medium"
        status = "experimental"
        attack = "T1562.001"
    strings:
        $a = "DeviceIoControl" ascii
        $b = "CreateServiceW" ascii
        $c = "StartServiceW" ascii
        $d = "TerminateProcess" ascii
        $e = "SeDebugPrivilege" ascii wide
    condition:
        uint16(0) == 0x5a4d and filesize < 50MB and all of ($a,$b,$c) and 1 of ($d,$e)
}
