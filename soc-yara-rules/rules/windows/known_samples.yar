import "hash"

rule windows_Lindnor_sha256 : windows ioc {
    meta:
        description = "Published Lindnor file fingerprints; exact samples only"
        reference = "https://www.security.com/threat-intelligence/lindnor-new-backdoor-anubis-ransomware"
        date = "2026-12-09"
        classification = "malware"
        confidence = "high"
        status = "experimental"
    condition:
        filesize > 0 and filesize <= 100MB and (
            hash.sha256(0, filesize) == "fc200686175559f4544a5de826905f09a68476d889690a3be40ac32356790cb8" or
            hash.sha256(0, filesize) == "5d2dd9caf2ae4a5083dbec16e688040456cdbc31eaeecbab78188e322ed0415b" or
            hash.sha256(0, filesize) == "ad9575a9ef2dcc9d2fd2a24376c418549d4b3db5564c22b20081d33cf7629e43"
        )
}

rule windows_Anubis_sha256 : windows ioc {
    meta:
        description = "Published Anubis file fingerprints; exact samples only"
        reference = "https://www.security.com/threat-intelligence/lindnor-new-backdoor-anubis-ransomware"
        date = "2026-12-09"
        classification = "malware"
        confidence = "high"
        status = "experimental"
    condition:
        filesize > 0 and filesize <= 100MB and (
            hash.sha256(0, filesize) == "e69b882218fa2a19fd351741874bfcd10a6ae91076e6a8483795e0e357f8d026"
        )
}

rule windows_Anubis_EDR_tools_sha256 : windows ioc {
    meta:
        description = "Published Anubis_EDR_tools file fingerprints; exact samples only"
        reference = "https://www.security.com/threat-intelligence/lindnor-new-backdoor-anubis-ransomware"
        date = "2026-12-09"
        classification = "campaign_tool"
        confidence = "high"
        status = "experimental"
    condition:
        filesize > 0 and filesize <= 100MB and (
            hash.sha256(0, filesize) == "6543ee9f89d80b2bcf08e98fb8e9e73a4b144a93c7b2a3f28e35de8f7e7a8a80" or
            hash.sha256(0, filesize) == "83eff3e51b69968a4ddd503b0b1dccfa8829d638f2dc00cc69640a29aea814f1" or
            hash.sha256(0, filesize) == "f8d4142a94269b4258f370ef2292d22a49cd6dee8266a7122f4531e9cc5d9a2f" or
            hash.sha256(0, filesize) == "aa779d811e00a30dfb56b994bdd63424cbf97617af737a218b6aff9f7c3a50f5" or
            hash.sha256(0, filesize) == "854c3e76beb200243ccf6af260e9a2089c2fc545f8f1b34d34c6fe86f2d056c3"
        )
}

rule windows_Anubis_vulnerable_drivers_sha256 : windows ioc {
    meta:
        description = "Published Anubis_vulnerable_drivers file fingerprints; exact samples only"
        reference = "https://www.security.com/threat-intelligence/lindnor-new-backdoor-anubis-ransomware"
        date = "2026-12-09"
        classification = "dual_use"
        confidence = "high"
        status = "experimental"
    condition:
        filesize > 0 and filesize <= 100MB and (
            hash.sha256(0, filesize) == "5abe477517f51d81061d2e69a9adebdcda80d36667d0afabe103fda4802d33db" or
            hash.sha256(0, filesize) == "72d0b5615b996cbb01b1ca139e627079094f734da48a0435ffd8480a25d0a258" or
            hash.sha256(0, filesize) == "e727d0753d2cd0b2f6eeba4cea53aa10b3ff3ed2afeb78f545fcf6d840f85c3e" or
            hash.sha256(0, filesize) == "9058388d05d984ca691a23ee70fcdbd3266c5cdc68ebc5aed95c67f1c502bc75" or
            hash.sha256(0, filesize) == "2fdfdd13a0c548bb68c9d5aa8599a9265d4659da3e237fe7a42ac6ac06b9a06a"
        )
}

rule windows_Lunex_sha256 : windows ioc {
    meta:
        description = "Published Lunex file fingerprints; exact samples only"
        reference = "https://www.ontinue.com/resource/lunex-unmasked-a-new-information-stealer-deployed-through-byovd"
        date = "2026-12-09"
        classification = "malware"
        confidence = "high"
        status = "experimental"
    condition:
        filesize > 0 and filesize <= 100MB and (
            hash.sha256(0, filesize) == "38e90affe37342ee36917cdc535fe9bf04589afa8430eb8d1ba1016adcfc1878" or
            hash.sha256(0, filesize) == "bf14cd6c3328ebd08e940478b5d1da04e9e5aa576d045d41950bf4f1e2456dd8" or
            hash.sha256(0, filesize) == "06f434695f93d7fd11eeff71358ff69fed79d310a66d993bbcc4ff979c117c90"
        )
}

rule windows_Lunex_BYOVD_driver_sha256 : windows ioc {
    meta:
        description = "Published Lunex_BYOVD_driver file fingerprints; exact samples only"
        reference = "https://www.ontinue.com/resource/lunex-unmasked-a-new-information-stealer-deployed-through-byovd"
        date = "2026-12-09"
        classification = "dual_use"
        confidence = "high"
        status = "experimental"
    condition:
        filesize > 0 and filesize <= 100MB and (
            hash.sha256(0, filesize) == "6e8b49cf70bf854e8c59c7d27cefa89406caf8978461190dabb86dafcd8554e1"
        )
}
