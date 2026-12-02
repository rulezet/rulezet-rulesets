rule capa_query_registry_key_via_offline_registry_library: CAPA HOST_INTERACTION REGISTRY FUNCTION T1012 C0036_006 {
  meta:
    description  = "query registry key via offline registry library (converted from capa rule)"
    namespace    = "host-interaction/registry"
    author       = "johnk3r"
    scope        = "function"
    attack       = "Discovery::Query Registry [T1012]"
    mbc          = "Operating System::Registry::Query Registry Value [C0036.006]"
    hash         = "5fbbfeed28b258c42e0cfeb16718b31c"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/host-interaction/registry/query-registry-key-via-offline-registry-library.yml"
    date         = "2021-05-25"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $api_arl = /\bORGetValue(A|W)?\b/ ascii wide

  condition:
    capa_pe_file and
    (
      $api_arl
    )
}