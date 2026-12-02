rule webshell_jsp_writer_nano_ren: WEBSHELL PROD {
  meta:
    description = "JSP file writer"
    license     = "https://creativecommons.org/licenses/by-nc/4.0/"
    author      = "Arnim Rupp"
    date        = "2021/01/24"
    hash        = "ac91e5b9b9dcd373eaa9360a51aa661481ab9429"
    hash        = "c718c885b5d6e29161ee8ea0acadb6e53c556513"

  strings:
    $payload1 = ".write" wide ascii
    $payload2 = "getBytes" fullword wide ascii

  condition:
    capa_jsp_input and
    capa_jsp_safe and
    2 of ($payload*) and
    (
      filesize < 210 or
      (
        filesize < 1000 and
        capa_gen_sus
      )
    )

}