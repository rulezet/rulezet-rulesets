rule webshell_php_dynamic_big: WEBSHELL PROD {
  meta:
    description = "PHP webshell using $a($code) for kind of eval with encoded blob to decode, e.g. b374k"
    license     = "https://creativecommons.org/licenses/by-nc/4.0/"
    author      = "Arnim Rupp"
    date        = "2021/02/07"
    score       = 50

  condition:
    filesize < 500KB and
    not capa_bin_files and
    capa_php_new_long and
    capa_php_dynamic and
    (
      webshell_encoded_stats or
      capa_gen_sus
    )
}