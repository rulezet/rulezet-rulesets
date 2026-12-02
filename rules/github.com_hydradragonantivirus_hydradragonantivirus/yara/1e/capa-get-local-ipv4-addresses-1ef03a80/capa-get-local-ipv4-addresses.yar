rule capa_get_local_IPv4_addresses: CAPA T1016 {
  meta:
    description  = "get local IPv4 addresses (converted from capa rule)"
    namespace    = "host-interaction/network/address"
    author       = "moritz.raabe@fireeye.com"
    scope        = "function"
    attack       = "Discovery::System Network Configuration Discovery [T1016]"
    hash         = "Practical Malware Analysis Lab 05-01.dll_:0x100037e6"
    hash         = "4C0553285D724DCAF5909924B4E3E90A"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/host-interaction/network/address/get-local-ipv4-addresses.yml"
    comment      = "This rule is incomplete because a branch inside an Or-statement had an unsupported feature and was skipped => coverage is reduced compared to the original capa rule. "
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $api_cqu = /\bGetAdaptersAddresses(A|W)?\b/ ascii wide

  condition:
    capa_pe_file and
    (
      (
        $api_cqu
      )
    )
}