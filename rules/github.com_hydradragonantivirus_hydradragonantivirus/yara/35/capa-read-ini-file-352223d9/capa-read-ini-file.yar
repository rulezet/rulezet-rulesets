rule capa_read__ini_file: CAPA C0051 {
  meta:
    description  = "read .ini file (converted from capa rule)"
    namespace    = "host-interaction/file-system/read"
    author       = "@_re_fox"
    author       = "michael.hunhoff@fireeye.com"
    scope        = "function"
    mbc          = "File System::Read File [C0051]"
    hash         = "1d8fd13c890060464019c0f07b928b1a"
    hash         = "E6234FB98F17201C232F4502015B47B3"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/host-interaction/file-system/read/read-ini-file.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $api_anp = /\bGetPrivateProfileInt(A|W)?\b/ ascii wide
    $api_anq = /\bGetPrivateProfileString(A|W)?\b/ ascii wide
    $api_anr = /\bGetPrivateProfileStruct(A|W)?\b/ ascii wide
    $api_ans = /\bGetPrivateProfileSection(A|W)?\b/ ascii wide
    $api_ant = /\bGetPrivateProfileSectionNames(A|W)?\b/ ascii wide

  condition:
    capa_pe_file and
    (
      (
        $api_anp
        or $api_anq
        or $api_anr
        or $api_ans
        or $api_ant
      )
    )
}