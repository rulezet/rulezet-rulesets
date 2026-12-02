rule webshell_php_encoded_big_ren: WEBSHELL PROD {
  meta:
    description = "PHP webshell using some kind of eval with encoded blob to decode"
    license     = "https://creativecommons.org/licenses/by-nc/4.0/"
    author      = "Arnim Rupp"
    date        = "2021/02/07"
    score       = 50
    hash        = "1d4b374d284c12db881ba42ee63ebce2759e0b14"

  condition:
    filesize < 1000KB and
    capa_php_new and
    capa_php_payload_evals and
    webshell_encoded_stats
}