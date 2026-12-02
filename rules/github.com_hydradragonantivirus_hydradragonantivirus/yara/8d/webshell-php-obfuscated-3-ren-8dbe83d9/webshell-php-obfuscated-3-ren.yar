rule webshell_php_obfuscated_3_ren: WEBSHELL PROD {
  meta:
    description = "PHP webshell which eval()s obfuscated string"
    license     = "https://creativecommons.org/licenses/by-nc/4.0/"
    author      = "Arnim Rupp"
    date        = "2021/04/17"

  strings:
    $obf1 = "chr(" wide ascii

  condition:
    capa_php_old_safe and
    (
      capa_php_callback or
      capa_php_payload_evals
    ) and
    capa_php_obfuscation_single and
    (
      filesize < 1KB or
      (
        filesize < 3KB and
        (
          capa_gen_sus or
          #obf1 > 10
        )
      )
    )
  
}