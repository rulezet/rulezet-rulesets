rule Pikabot_JS_Delivery_Stager {
    meta:
        author = "Dragon Threat Intelligence"
        description = "Detects obfuscated JavaScript/WSF stager delivering Pikabot"
        date = "2026-03-24"
        threat_level = "High"
    strings:
        $wscript1 = "WScript.CreateObject" ascii nocase
        $wscript2 = "MSXML2.ServerXMLHTTP" ascii nocase
        $stream = "ADODB.Stream" ascii nocase
        $eval = "eval(" ascii nocase
        $enc = /[a-zA-Z0-9+\/=]{100,}/ ascii
    condition:
        filesize < 200KB and
        (2 of ($wscript*, $stream)) and
        $eval and $enc
}