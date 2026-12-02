rule capa_generate_random_numbers_via_WinAPI: CAPA C0021_003 {
  meta:
    description  = "generate random numbers via WinAPI (converted from capa rule)"
    namespace    = "data-manipulation/prng"
    author       = "michael.hunhoff@fireeye.com"
    author       = "johnk3r"
    scope        = "function"
    mbc          = "Cryptography::Generate Pseudo-random Sequence::Use API [C0021.003]"
    hash         = "ba947eb07d8c823949316a97364d060f"
    hash         = "3ca359f5085bb96a7950d4735b089ffe"
    hash         = "e59ffeaf7acb0c326e452fa30bb71a36"
    hash         = "1195d0d18be9362fb8dd9e1738404c9d"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/data-manipulation/prng/generate-random-numbers-via-winapi.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $api_awy = /\bBCryptGenRandom(A|W)?\b/ ascii wide
    $api_awz = /\bCryptGenRandom(A|W)?\b/ ascii wide

  condition:
    capa_pe_file and
    (
      (
        $api_awy
        or $api_awz
      )
    )
}