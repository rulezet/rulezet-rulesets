rule webshell_php_obfuscated_ren: WEBSHELL PROD {
  meta:
    description = "PHP webshell obfuscated"
    license     = "https://creativecommons.org/licenses/by-nc/4.0/"
    author      = "Arnim Rupp"
    date        = "2021/01/12"
    hash        = "eec9ac58a1e763f5ea0f7fa249f1fe752047fa60"

  condition:
        not php_false_positive and
    capa_php_old_safe and
    capa_php_obfuscation_multi and
    capa_php_payload_evals
}