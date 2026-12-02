rule capa_disable_driver_code_integrity: CAPA {
  meta:
    description  = "disable driver code integrity (converted from capa rule)"
    namespace    = "host-interaction/driver"
    author       = "william.ballenthin@fireeye.com"
    scope        = "function"
    references   = "https://www.fuzzysecurity.com/tutorials/28.html"
    references   = "https://j00ru.vexillium.org/2010/06/insight-into-the-driver-signature-enforcement/"
    hash         = "31CEE4F66CF3B537E3D2D37A71F339F4"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/host-interaction/driver/disable-driver-code-integrity.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $str_aol = "CiInitialize" ascii wide      $re_aom  = /g_CiEnabled/ ascii wide      $re_aon  = /g_CiOptions/ ascii wide  
  condition:
    capa_pe_file and
    (
      (
        $str_aol
        or $re_aom
        or $re_aon
      )
    )
}