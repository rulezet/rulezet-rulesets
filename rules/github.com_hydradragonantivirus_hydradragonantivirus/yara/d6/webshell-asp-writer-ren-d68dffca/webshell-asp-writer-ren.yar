rule webshell_asp_writer_ren: WEBSHELL PROD {
  meta:
    description = "ASP webshell which only writes an uploaded file to disk"
    license     = "https://creativecommons.org/licenses/by-nc/4.0/"
    author      = "Arnim Rupp"
    date        = "2021/03/07"
    score       = 60

  strings:
    $sus1  = "password" fullword wide ascii
    $sus2  = "pwd" fullword wide ascii
    $sus3  = "<asp:TextBox" fullword nocase wide ascii
    $sus4  = "\"upload\"" wide ascii
    $sus5  = "\"Upload\"" wide ascii
    $sus6  = "gif89" wide ascii
    $sus7  = "\"&\"" wide ascii
    $sus8  = "authkey" fullword wide ascii
    $sus9  = "AUTHKEY" fullword wide ascii
    $sus10 = "test.asp" fullword wide ascii
    $sus11 = "cmd.asp" fullword wide ascii
    $sus12 = ".Write(Request." wide ascii
    $sus13 = "<textarea " wide ascii
    $sus14 = "\"unsafe" fullword wide ascii
    $sus15 = "'unsafe" fullword wide ascii
    $sus16 = "Army" fullword wide ascii

  condition:
    capa_asp and
    capa_asp_input and
    capa_asp_write_file and
    (
      filesize < 400 or
      (
        filesize < 6000 and
        1 of ($sus*)
      )
    )

}