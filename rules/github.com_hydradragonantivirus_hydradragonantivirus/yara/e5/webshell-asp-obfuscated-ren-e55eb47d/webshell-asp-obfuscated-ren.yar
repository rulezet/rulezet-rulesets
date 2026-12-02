rule webshell_asp_obfuscated_ren: WEBSHELL PROD {
  meta:
    description = "ASP webshell obfuscated"
    license     = "https://creativecommons.org/licenses/by-nc/4.0/"
    author      = "Arnim Rupp"
    date        = "2021/01/12"
    
  strings:
    $asp_obf1 = "/*-/*-*/" wide ascii
    $asp_obf2 = "u\"+\"n\"+\"s" wide ascii
    $asp_obf3 = "\"e\"+\"v" wide ascii
    $asp_obf4 = "a\"+\"l\"" wide ascii
    $asp_obf5 = "\"+\"(\"+\"" wide ascii
    $asp_obf6 = "q\"+\"u\"" wide ascii
    $asp_obf7 = "\"u\"+\"e" wide ascii
    $asp_obf8 = "/*//*/" wide ascii

  condition:
    filesize < 100KB and
    capa_asp and
    (
      (
        capa_asp_payload or
        capa_asp_write_file
      ) and (
        capa_asp_obfuscation_multi or
        any of ($asp_obf*)
      ) or
      capa_asp_obfuscation_obviously
    )
}