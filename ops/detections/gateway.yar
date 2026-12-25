rule Possible_Artex_Header {
    meta:
        description = "Apply only to an exported user-agent field"
        reference = "https://attack.mitre.org/software/S9069/"
    strings:
        $prefix = "artex-enrich/" ascii nocase
    condition:
        $prefix at 0 and filesize > 13 and filesize <= 512
}
