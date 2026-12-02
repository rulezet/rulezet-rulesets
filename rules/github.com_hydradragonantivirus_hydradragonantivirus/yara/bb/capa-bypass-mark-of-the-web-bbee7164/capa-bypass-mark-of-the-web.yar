rule capa_bypass_Mark_of_the_Web: CAPA T1553_005 {
  meta:
    description  = "bypass Mark of the Web (converted from capa rule)"
    namespace    = "host-interaction/file-system"
    author       = "william.ballenthin@fireeye.com"
    scope        = "function"
    attack       = "Defense Evasion::Subvert Trust Controls::Mark-of-the-Web Bypass [T1553.005]"
    hash         = "48c7ad2d9d482cb11898f2719638ceed"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/host-interaction/file-system/bypass-mark-of-the-web.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $api_amd = /\bDeleteFile(A|W)?\b/ ascii wide
    $str_ame = ":Zone.Identifier" ascii wide      $str_amf = "%s:Zone.Identifier" ascii wide  
  condition:
    capa_pe_file and
    (
      $api_amd
      and (
        $str_ame
        or $str_amf
      )
    )
}