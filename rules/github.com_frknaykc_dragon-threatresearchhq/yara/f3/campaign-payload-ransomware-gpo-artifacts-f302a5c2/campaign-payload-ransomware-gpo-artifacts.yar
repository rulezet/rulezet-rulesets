rule Campaign_PAYLOAD_Ransomware_GPO_Artifacts {
    meta:
        description = "Detects XML or script configurations containing PAYLOAD GPO GUIDs and filenames"
        author = "Dragon-ThreatResearchHQ"
        reference = "https://securelist.com/tr/payload-ransomware-via-group-policy/121335/"
        date = "2026-09-24"
    strings:
        $gpo_guid1 = "{C897F2C7-C2AC-4E6F-BF48-58036FF29E79}" ascii wide nocase
        $gpo_guid2 = "{22099AD2-E062-4F56-B574-5099BBA4E7A6}" ascii wide nocase
        $note = "README-payload.txt" ascii wide nocase
        $wall = "payload.jpg" ascii wide nocase
    condition:
        $gpo_guid1 or $gpo_guid2 or ($note and $wall)
}