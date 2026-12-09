rule Android_TZRat_DEX_markers : android hunt {
    meta:
        description = "TZRat-related markers in extracted DEX, not a whole APK"
        reference = "https://www.eset.com/blog/en/research/silent-takeover-new-android-malware-secretly-streams-screens/"
        date = "2026-12-09"
        confidence = "medium"
        status = "experimental"
        attack = "T1417"
    strings:
        $a = "tz-admin" ascii
        $b = "tz_config" ascii
        $c = "tz_keylog.db" ascii
        $d = "tianzeadmin" ascii
    condition:
        uint32(0) == 0x0a786564 and filesize < 50MB and 3 of them
}

rule Android_Keenadu_loader_markers : android hunt {
    meta:
        description = "Candidate Keenadu loader in extracted DEX"
        reference = "https://securelist.com/keenadu-android-backdoor/118913/"
        date = "2026-12-09"
        confidence = "medium"
        status = "experimental"
        attack = "T1407"
    strings:
        $a = "com.hs.client.TEUtils" ascii
        $b = "com.hs.helper.NativeMain" ascii
        $c = "libhshelper.so" ascii
        $d = "startMars" ascii
    condition:
        uint32(0) == 0x0a786564 and filesize < 50MB and 2 of them
}

rule Android_BADBOX3_infrastructure_in_binary : android hunt {
    meta:
        description = "Multiple reported BADBOX3 infrastructure markers in DEX or ELF"
        reference = "https://www.humansecurity.com/learn/blog/satori-threat-intelligence-disruption-badbox-3-0-hides-the-largest-ad-fraud-operation-ever-disclosed-inside-infected-tv-boxes/"
        date = "2026-12-09"
        confidence = "medium"
        status = "experimental"
        attack = "T1437"
    strings:
        $a = "api.drgdj.top" ascii
        $b = "file.drgdj.top" ascii
        $c = "api.pixelpioneerss.com" ascii
        $d = "bur.thedynamicleap.com" ascii
    condition:
        (uint32(0) == 0x0a786564 or uint32(0) == 0x464c457f) and filesize < 50MB and 2 of them
}

rule Android_Vo1d_startup_script_markers : android hunt {
    meta:
        description = "Co-occurring Vo1d paths in startup configuration; verify against OEM baseline"
        reference = "https://news.drweb.com/show/?i=14900"
        date = "2026-12-09"
        confidence = "medium"
        status = "experimental"
        attack = "T1624"
    strings:
        $a = "/system/xbin/vo1d" ascii
        $b = "/system/xbin/wd" ascii
    condition:
        filesize < 1MB and all of them
}
