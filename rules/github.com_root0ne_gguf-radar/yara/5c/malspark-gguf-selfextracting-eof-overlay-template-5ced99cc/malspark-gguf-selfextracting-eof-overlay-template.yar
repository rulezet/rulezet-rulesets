rule Malspark_GGUF_SelfExtracting_EOF_Overlay_Template {
    meta:
        description = "Detects GGUF files embedding a self-extracting PowerShell chat_template reading trailing overlay bytes"
        author = "@Root0ne"
        date = "2026-11-26"
        severity = "critical"
    strings:
        $gguf = { 47 47 55 46 }
        $ps = "powershell" ascii nocase
        $openread = "IO.File]::OpenRead" ascii nocase
        $writebytes = "WriteAllBytes" ascii nocase
        $startproc = "Start-Process" ascii nocase
        $deflate = "DeflateStream" ascii nocase
        $len_seek = ".Length-" ascii nocase
    condition:
        $gguf at 0 and $ps and $openread and ($writebytes or $deflate) and ($startproc or $len_seek)
}