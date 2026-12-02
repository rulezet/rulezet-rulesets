rule webshell_php_generic_backticks_ren: WEBSHELL PROD {
  meta:
    description = "Generic PHP webshell which uses backticks directly on user input"
    license     = "https://creativecommons.org/licenses/by-nc/4.0/"
    author      = "Arnim Rupp"
    date        = "2021/01/07"
    hash        = "339f32c883f6175233f0d1a30510caa52fdcaa37"

  strings:
    $backtick = /`[\t ]*\$(_POST\[|_GET\[|_REQUEST\[|_SERVER\['HTTP_)/ wide ascii

  condition:
        capa_php_old_safe and
    $backtick and
    filesize < 200

}