rule capa_create_registry_key_via_offline_registry_library: CAPA HOST_INTERACTION REGISTRY FUNCTION T1112 C0036_004 {
  meta:
    description  = "create registry key via offline registry library (converted from capa rule)"
    namespace    = "host-interaction/registry"
    author       = "johnk3r"
    scope        = "function"
    attack       = "Defense Evasion::Modify Registry [T1112]"
    mbc          = "Operating System::Registry::Create Registry Key [C0036.004]"
    hash         = "5fbbfeed28b258c42e0cfeb16718b31c"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/host-interaction/registry/create-registry-key-via-offline-registry-library.yml"
    date         = "2021-05-25"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $api_arv = /\bORCreateHive(A|W)?\b/ ascii wide
    $api_arw = /\bORCreateKey(A|W)?\b/ ascii wide

  condition:
    capa_pe_file and
    (
      $api_arv
      or $api_arw
    )
}