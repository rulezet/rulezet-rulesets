rule capa_identify_ATM_dispenser_service_provider: CAPA {
  meta:
    description  = "identify ATM dispenser service provider (converted from capa rule)"
    namespace    = "targeting/automated-teller-machine"
    author       = "william.ballenthin@fireeye.com"
    scope        = "file"
    references   = "https://doc.axxonsoft.com/confluence/display/atm70en/Configuring+the+connection+to+the+dispenser+service+provider"
    hash         = "b2ad4409323147b63e370745e5209996"
    hash         = "1f094dd65be477d15d871e72f0fdce5e"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/targeting/automated-teller-machine/identify-atm-dispenser-service-provider.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $str_bod = "CurrencyDispenser1" ascii wide
    $str_boe = "CDM30" ascii wide
    $str_bof = "DBD_AdvFuncDisp" ascii wide

  condition:
    capa_pe_file and
    (
      $str_bod
      or $str_boe
      or $str_bof
    )
}