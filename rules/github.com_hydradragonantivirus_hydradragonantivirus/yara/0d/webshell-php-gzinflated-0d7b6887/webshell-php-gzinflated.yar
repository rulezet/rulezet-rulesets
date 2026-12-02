rule webshell_php_gzinflated: WEBSHELL PROD {
  meta:
    description = "PHP webshell which directly eval()s obfuscated string"
    license     = "https://creativecommons.org/licenses/by-nc/4.0/"
    author      = "Arnim Rupp"
    date        = "2021/01/12"
    hash        = "49e5bc75a1ec36beeff4fbaeb16b322b08cf192d"

  strings:
    $payload2 = /eval\s?\(\s?("\?>".)?gzinflate\s?\(\s?base64_decode\s?\(/ wide ascii nocase
    $payload4 = /eval\s?\(\s?("\?>".)?gzuncompress\s?\(\s?(base64_decode|gzuncompress)/ wide ascii nocase
    $payload6 = /eval\s?\(\s?("\?>".)?gzdecode\s?\(\s?base64_decode\s?\(/ wide ascii nocase
    $payload7 = /eval\s?\(\s?base64_decode\s?\(/ wide ascii nocase
    $payload8 = /eval\s?\(\s?pack\s?\(/ wide ascii nocase

        $fp1 = "YXBpLnRlbGVncmFtLm9"

  condition:
    filesize < 700KB and
    not php_false_positive and
    capa_php_old_safe and
    1 of ($payload*) and
    not any of ($fp*)
}