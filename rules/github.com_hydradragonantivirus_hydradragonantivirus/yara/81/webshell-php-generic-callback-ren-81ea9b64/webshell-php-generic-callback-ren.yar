rule webshell_php_generic_callback_ren: WEBSHELL PROD {
  meta:
    description = "php webshell having some kind of input and using a callback to execute the payload. restricted to small files or would give lots of false positives"
    license     = "https://creativecommons.org/licenses/by-nc/4.0/"
    author      = "Arnim Rupp"
    date        = "2021/01/14"
    hash        = "e98889690101b59260e871c49263314526f2093f"

  condition:
    not php_false_positive and
    not php_false_positive_tiny and
    capa_php_input and
    capa_php_callback and
    (
      filesize < 1000 or
      capa_gen_sus
    )
}