rule webshell_hunting_asp_includer: WEBSHELL HUNT {
  meta:
    description = "Suspicious: Might be ASP webshell includer, check the included file"
    license     = "https://creativecommons.org/licenses/by-nc/4.0/"
    author      = "Arnim Rupp"
    date        = "2021/03/07"
    score       = 40

  strings:
    $asp_include1 = "#include file=" nocase wide ascii
    $asp_include2 = "#include virtual=" nocase wide ascii

  condition:
    filesize < 100 and
    capa_asp and
    any of ($asp_include*)
}