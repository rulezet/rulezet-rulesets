rule capa_references_logon_banner: CAPA {
  meta:
    description  = "references logon banner (converted from capa rule)"
    namespace    = "host-interaction/gui/logon"
    author       = "@_re_fox"
    scope        = "basic block"
    hash         = "c3341b7dfbb9d43bca8c812e07b4299f"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/host-interaction/gui/logon/references-logon-banner.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $re_aoy = /\\Microsoft\\Windows\\CurrentVersion\\Policies\\System/ ascii wide
    $re_aoz = /LegalNoticeCaption/ ascii wide
    $re_apa = /LegalNoticeText/ ascii wide

  condition:
    capa_pe_file and
    (
      $re_aoy
      and (
        $re_aoz
        or $re_apa
      )
    )
}