rule capa_register_minifilter_driver: CAPA {
  meta:
    description  = "register minifilter driver (converted from capa rule)"
    namespace    = "host-interaction/filter"
    author       = "michael.hunhoff@fireeye.com"
    scope        = "basic block"
    references   = "https://docs.microsoft.com/en-us/windows-hardware/drivers/ifs/filter-manager-concepts"
    hash         = "B5F85C26D7AA5A1FB4AF5821B6B5AB9B"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/host-interaction/filter/register-minifilter-driver.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $api_alv = /\bFltRegisterFilter(A|W)?\b/ ascii wide

  condition:
    capa_pe_file and
    (
      $api_alv
    )
}