rule APT28_HeadLace_VBS_Stager {
    meta:
        author = "Dragon Threat Intelligence"
        description = "Detects APT28 HeadLace multi-stage VBScript loader"
        actor = "APT28 / Fancy Bear"
        date = "2026-03-24"
        threat_level = "High"
    strings:
        $v1 = "WScript.CreateObject(\"WScript.Shell\")" ascii nocase
        $v2 = "MSXML2.XMLHTTP" ascii nocase
        $v3 = "ADODB.Stream" ascii nocase
        $v4 = ".run \"cmd.exe /c" ascii nocase
        $enc = /[a-zA-Z0-9+\/=]{150,}/ ascii
    condition:
        filesize < 500KB and (3 of ($v*)) and $enc
}