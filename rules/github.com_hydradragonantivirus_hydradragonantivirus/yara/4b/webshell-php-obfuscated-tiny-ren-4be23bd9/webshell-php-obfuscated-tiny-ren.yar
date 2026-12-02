rule webshell_php_obfuscated_tiny_ren: WEBSHELL PROD {
  meta:
    description = "PHP webshell obfuscated"
    license     = "https://creativecommons.org/licenses/by-nc/4.0/"
    author      = "Arnim Rupp"
    date        = "2021/01/12"

  strings:
        $obf1 = /\w'\.'\w/ wide ascii
    $obf2 = /\w\"\.\"\w/ wide ascii
    $obf3 = "].$" wide ascii

  condition:
    filesize < 500 and
    not php_false_positive and
    capa_php_old_safe and
    capa_php_payload_evals and
    (
      (#obf1 + #obf2) > 2 or
      #obf3 > 10
    )
}