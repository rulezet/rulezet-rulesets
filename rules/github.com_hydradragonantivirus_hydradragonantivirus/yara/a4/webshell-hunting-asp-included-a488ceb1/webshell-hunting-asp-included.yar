rule webshell_hunting_asp_included: WEBSHELL HUNT {
  meta:
    description = "Suspicious: Might be ASP webshell included, check for the including file"
    license     = "https://creativecommons.org/licenses/by-nc/4.0/"
    author      = "Arnim Rupp"
    date        = "2021/03/07"
    score       = 40

  strings:
    $sus1 = "cmd.exe" nocase wide ascii
    $sus2 = "execute" nocase wide ascii
    $sus3 = "shell" nocase wide ascii

  condition:
        not capa_php_old_safe and
    (
      capa_asp_payload or
      capa_asp_write_file
    ) and (
      filesize < 200 or
      (
        capa_asp_input and
        (
          filesize < 400 or
          (
            filesize < 800 and
            any of ($sus*)
          )
        )
      )
    )
}