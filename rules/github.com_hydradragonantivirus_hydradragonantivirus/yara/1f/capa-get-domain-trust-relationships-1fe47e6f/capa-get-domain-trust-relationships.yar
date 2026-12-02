rule capa_get_domain_trust_relationships: CAPA T1482 {
  meta:
    description  = "get domain trust relationships (converted from capa rule)"
    namespace    = "collection/network"
    author       = "johnk3r"
    scope        = "function"
    attack       = "Discovery::Domain Trust Discovery  [T1482]"
    hash         = "0796f1c1ea0a142fc1eb7109a44c86cb"
    hash         = "0731679c5f99e8ee65d8b29a3cabfc6b"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/collection/network/get-domain-trust-relationships.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $re_brn  = /nltest/ nocase ascii wide
    $re_bro  = /\/domain_trusts/ nocase ascii wide
    $re_brp  = /\/dclist/ nocase ascii wide
    $re_brq  = /\/all_trusts/ nocase ascii wide
    $api_brr = /\bDsEnumerateDomainTrusts(A|W)?\b/ ascii wide

  condition:
    capa_pe_file and
    (
      (
        $re_brn
        and (
          $re_bro
          or $re_brp
          or $re_brq
        )
      )
      or $api_brr
    )
}