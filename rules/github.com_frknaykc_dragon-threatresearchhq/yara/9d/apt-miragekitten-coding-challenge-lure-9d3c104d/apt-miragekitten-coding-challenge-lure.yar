rule APT_MirageKitten_Coding_Challenge_Lure {
    meta:
        description = "Detects trojanized coding challenge lures distributed by Mirage Kitten"
        author = "Dragon-ThreatResearchHQ"
        reference = "https://securelist.com/mirage-kitten-new-backdoors-noderabbit-pollcat/121244/"
        threat_actor = "Mirage Kitten / UNC1549"
        date = "2026-09-24"
    strings:
        $lure_s3 = "oracle-challenge.s3.us-east-1.amazonaws.com" ascii wide
        $readme_instr = "server.js was bug-free and should not be modified" ascii wide nocase
        $taskflow = "TaskFlow" ascii wide
    condition:
        $lure_s3 or
        ($readme_instr and $taskflow)
}