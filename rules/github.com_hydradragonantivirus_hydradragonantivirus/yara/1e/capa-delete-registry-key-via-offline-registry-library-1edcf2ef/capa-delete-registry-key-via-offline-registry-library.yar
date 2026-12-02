rule capa_delete_registry_key_via_offline_registry_library: CAPA HOST_INTERACTION REGISTRY FUNCTION T1112 C0036_002 C0036_007 {
  meta:
    description  = "delete registry key via offline registry library (converted from capa rule)"
    namespace    = "host-interaction/registry"
    author       = "johnk3r"
    scope        = "function"
    attack       = "Defense Evasion::Modify Registry [T1112]"
    mbc          = "Operating System::Registry::Delete Registry Key [C0036.002]"
    mbc          = "Operating System::Registry::Delete Registry Value [C0036.007]"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/nursery/delete-registry-key-via-offline-registry-library.yml"
    capa_nursery = "True"
    date         = "2021-05-25"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $api_bes = /\bORDeleteKey(A|W)?\b/ ascii wide
    $api_bet = /\bORDeleteValue(A|W)?\b/ ascii wide

  condition:
    capa_pe_file and
    (
      $api_bes
      or $api_bet
    )
}