rule capa_reference_Diebold_ATM_routines: CAPA {
  meta:
    description  = "reference Diebold ATM routines (converted from capa rule)"
    namespace    = "targeting/automated-teller-machine/diebold-nixdorf"
    author       = "william.ballenthin@fireeye.com"
    scope        = "file"
    references   = "https://www.fireeye.com/blog/threat-research/2017/01/new_ploutus_variant.html"
    hash         = "b2ad4409323147b63e370745e5209996"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/targeting/automated-teller-machine/diebold-nixdorf/reference-diebold-atm-routines.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $str_bot = "DBD_AdvFuncDisp" ascii wide
    $str_bou = "DBD_EPP4" ascii wide

  condition:
    capa_pe_file and
    (
      $str_bot
      or $str_bou
    )
}