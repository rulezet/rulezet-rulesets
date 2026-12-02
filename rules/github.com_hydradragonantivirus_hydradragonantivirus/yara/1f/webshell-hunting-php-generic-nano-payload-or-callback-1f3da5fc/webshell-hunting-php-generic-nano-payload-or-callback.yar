rule webshell_hunting_php_generic_nano_payload_or_callback: WEBSHELL HUNT {
  meta:
    description = "Suspicious: PHP webshell having some method to execute code, no check where it comes from. Restricted to small files or would give lots of false positives"
    license     = "https://creativecommons.org/licenses/by-nc/4.0/"
    author      = "Arnim Rupp"
    date        = "2021/01/14"
    score       = 40
    hash        = "29c80a36f0919c39fb0de4732c506da5eee89783"
    hash        = "76e3491998b76f83b570a4bb66e65dd0de629e9a"

  strings:
    $fp1 = "__DIR__" wide ascii

  condition:
    filesize < 500 and
    capa_php_old_safe and
    (
      (capa_php_payload_evals or capa_php_payload_execs) or
      capa_php_callback
    ) and
    not any of ($fp*)
}