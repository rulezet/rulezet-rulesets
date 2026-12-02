rule capa_reference_Base64_string: CAPA T1027 C0026_001 C0019 {
  meta:
    description  = "reference Base64 string (converted from capa rule)"
    namespace    = "data-manipulation/encoding/base64"
    author       = "moritz.raabe@fireeye.com"
    scope        = "file"
    attack       = "Defense Evasion::Obfuscated Files or Information [T1027]"
    mbc          = "Data::Encode Data::Base64 [C0026.001]"
    mbc          = "Data::Check String [C0019]"
    hash         = "BFB9B5391A13D0AFD787E87AB90F14F5"
    hash         = "074072B261FC27B65C72671F13510C05"
    hash         = "5DB2D2BE20D59AA0BE6709A6850F1775"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/data-manipulation/encoding/base64/reference-base64-string.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $re_atv = /ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/ ascii wide

  condition:
    capa_pe_file and

    $re_atv
}