rule MAL_FIN13_LATCHKEY {
  meta:
    description   = "Matches strings found in LATCHKEY ps2exe loader used by FIN13 (AKA: ElephantBeetle, SQUAB SPIDER)"
    last_modified = "2024-04-03"
    author        = "@petermstewart"
    DaysofYara    = "94/100"
    sha256        = "b23621caf5323e2207d8fbf5bee0a9bd9ce110af64b8f5579a80f2767564f917"
    ref           = "https://www.mandiant.com/resources/blog/fin13-cybercriminal-mexico"

  strings:
    $a1 = "Unhandeled exception in PS2EXE" wide
    $b1 = "function Out-Minidump" base64wide
    $b2 = "$MiniDumpWriteDump = $WERNativeMethods.GetMethod('MiniDumpWriteDump', $Flags)" base64wide
    $b3 = "Get-Process lsass | Out-Minidump" base64wide

  condition:
    filesize < 50KB and
    file_pe_header and
    all of them
}