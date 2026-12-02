rule capa_open_registry_key_via_offline_registry_library: CAPA HOST_INTERACTION REGISTRY FUNCTION C0036_003 {
  meta:
    description  = "open registry key via offline registry library (converted from capa rule)"
    namespace    = "host-interaction/registry"
    author       = "johnk3r"
    scope        = "function"
    mbc          = "Operating System::Registry::Open Registry Key [C0036.003]"
    hash         = "5fbbfeed28b258c42e0cfeb16718b31c"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/host-interaction/registry/open-registry-key-via-offline-registry-library.yml"
    date         = "2021-05-25"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $api_aqp = /\bOROpenHive(A|W)?\b/ ascii wide
    $api_aqq = /\bOROpenKey(A|W)?\b/ ascii wide

  condition:
    capa_pe_file and
    (
      $api_aqp
      or $api_aqq
    )
}