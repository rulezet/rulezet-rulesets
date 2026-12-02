rule webshell_php_generic: WEBSHELL PROD {
  meta:
    description = "php webshell having some kind of input and some kind of payload. restricted to small files or big ones inclusing suspicious strings"
    license     = "https://creativecommons.org/licenses/by-nc/4.0/"
    author      = "Arnim Rupp"
    date        = "2021/01/14"
    hash        = "bee1b76b1455105d4bfe2f45191071cf05e83a309ae9defcf759248ca9bceddd"

  strings:
    $wfp_tiny1 = "escapeshellarg" fullword
    $wfp_tiny2 = "addslashes" fullword

  condition:
    not php_false_positive_tiny and
    capa_php_old_safe and
    capa_php_input and
    (capa_php_payload_evals or capa_php_payload_execs) and
    (
      (
        filesize < 1000 and
        not any of ($wfp_tiny*)
      ) or (
        capa_gen_sus and
        (
          filesize > 5KB or
          not any of ($wfp_tiny*)
        )
      ) or (
        filesize < 500KB and
        capa_php_payload_multiple
      )
    )
}