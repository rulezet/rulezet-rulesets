rule webshell_asp_generic_tiny_ren: WEBSHELL PROD {
  meta:
    description = "Generic tiny ASP webshell which uses any eval/exec function indirectly on user input or writes a file"
    license     = "https://creativecommons.org/licenses/by-nc/4.0/"
    author      = "Arnim Rupp"
    date        = "2021/01/07"
    hash        = "990e3f129b8ba409a819705276f8fa845b95dad0"
    hash        = "52ce724580e533da983856c4ebe634336f5fd13a"

  strings:
    $fp1 = "net.rim.application.ipproxyservice.AdminCommand.execute"

  condition:
    capa_asp and
    capa_asp_input and
    not 1 of ($fp*) and
    not capa_bin_files and
    (
      filesize < 700 and
      (
        capa_asp_payload or
        capa_asp_write_file
      )
    )
}