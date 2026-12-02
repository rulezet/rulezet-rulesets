rule webshell_jsp_generic_ren: WEBSHELL PROD {
  meta:
    description = "Generic JSP webshell"
    license     = "https://creativecommons.org/licenses/by-nc/4.0/"
    author      = "Arnim Rupp"
    date        = "2021/01/07"
    hash        = "4762f36ca01fb9cda2ab559623d2206f401fc0b1"
    hash        = "bdaf9279b3d9e07e955d0ce706d9c42e4bdf9aa1"
    hash        = "ee9408eb923f2d16f606a5aaac7e16b009797a07"

  strings:
    $susp0 = "cmd" fullword nocase ascii wide
    $susp1 = "command" fullword nocase ascii wide
    $susp2 = "shell" fullword nocase ascii wide
    $susp3 = "download" fullword nocase ascii wide
    $susp4 = "upload" fullword nocase ascii wide
    $susp5 = "Execute" fullword nocase ascii wide
    $susp6 = "\"pwd\"" ascii wide
    $susp7 = "\"</pre>" ascii wide

    $fp1 = "command = \"cmd.exe /c set\";"

  condition:
    filesize < 300KB and
    not capa_bin_files and
    capa_jsp_safe and
    capa_jsp_input and
    capa_jsp_payload and
    not any of ($fp*) and
    any of ($susp*)
}