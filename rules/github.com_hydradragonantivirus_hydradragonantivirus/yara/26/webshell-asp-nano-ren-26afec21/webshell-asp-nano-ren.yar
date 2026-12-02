rule webshell_asp_nano_ren: WEBSHELL PROD {
  meta:
    description = "Generic ASP webshell which uses any eval/exec function"
    license     = "https://creativecommons.org/licenses/by-nc/4.0/"
    author      = "Arnim Rupp"
    date        = "2021/01/13"
    hash        = "3b7910a499c603715b083ddb6f881c1a0a3a924d"
    hash        = "990e3f129b8ba409a819705276f8fa845b95dad0"
    hash        = "22345e956bce23304f5e8e356c423cee60b0912c"
    hash        = "c84a6098fbd89bd085526b220d0a3f9ab505bcba"
    hash        = "b977c0ad20dc738b5dacda51ec8da718301a75d7"

  strings:
    $susasp1  = "/*-/*-*/"
    $susasp2  = "(\"%1"
    $susasp3  = /[Cc]hr\([Ss]tr\(/
    $susasp4  = "cmd.exe"
    $susasp5  = "cmd /c"
    $susasp7  = "FromBase64String"
        $susasp8  = "UmVxdWVzdC"
    $susasp9  = "cmVxdWVzdA"
    $susasp10 = "/*//*/"
    $susasp11 = "(\"/*/\""
    $susasp12 = "eval(eval("
    $fp1      = "eval a"
    $fp2      = "'Eval'"
    $fp3      = "Eval(\""

  condition:
    capa_asp and
    (
      capa_asp_payload or
      capa_asp_write_file
    ) and
    not any of ($fp*) and
    (
      filesize < 200 or
      (
        filesize < 1000 and
        any of ($susasp*)
      )
    )
}