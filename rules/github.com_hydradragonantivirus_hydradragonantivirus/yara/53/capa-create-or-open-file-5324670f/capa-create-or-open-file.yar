rule capa_create_or_open_file: CAPA BASICBLOCK C0016 {
  meta:
    description  = "create or open file (converted from capa rule)"
    author       = "michael.hunhoff@fireeye.com"
    lib          = "True"
    scope        = "basic block"
    mbc          = "File System::Create File [C0016]"
    hash         = "B5F85C26D7AA5A1FB4AF5821B6B5AB9B"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/lib/create-or-open-file.yml"
    date         = "2021-05-25"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $api_aaa = /\bCreateFile(A|W)?\b/ ascii wide
    $api_aab = /\bCreateFileEx(A|W)?\b/ ascii wide
    $api_aac = /\bIoCreateFile(A|W)?\b/ ascii wide
    $api_aad = /\bIoCreateFileEx(A|W)?\b/ ascii wide
    $api_aae = /\bZwOpenFile(A|W)?\b/ ascii wide
    $api_aaf = /\bZwCreateFile(A|W)?\b/ ascii wide
    $api_aag = /\bNtOpenFile(A|W)?\b/ ascii wide
    $api_aah = /\bNtCreateFile(A|W)?\b/ ascii wide

  condition:
    capa_pe_file and
    (
      $api_aaa
      or $api_aab
      or $api_aac
      or $api_aad
      or $api_aae
      or $api_aaf
      or $api_aag
      or $api_aah
    )
}