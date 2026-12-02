rule capa_capture_public_ip: CAPA T1016 {
  meta:
    description  = "capture public ip (converted from capa rule)"
    namespace    = "collection/network"
    author       = "@_re_fox"
    scope        = "function"
    attack       = "Discovery::System Network Configuration Discovery [T1016]"
    hash         = "84f1b049fa8962b215a77f51af6714b3"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/collection/network/capture-public-ip.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $api_brt = /\bInternetOpen(A|W)?\b/ ascii wide
    $api_bru = /\bInternetOpenUrl(A|W)?\b/ ascii wide
    $api_brv = /\bInternetReadFile(A|W)?\b/ ascii wide
    $re_brw  = /bot\.whatismyipaddress\.com/ ascii wide
    $re_brx  = /ipinfo\.io\/ip/ ascii wide
    $re_bry  = /checkip\.dyndns\.org/ ascii wide
    $re_brz  = /ifconfig\.me/ ascii wide
    $re_bsa  = /ipecho\.net\/plain/ ascii wide
    $re_bsb  = /api\.ipify\.org/ ascii wide
    $re_bsc  = /checkip\.amazonaws\.com/ ascii wide
    $re_bsd  = /icanhazip\.com/ ascii wide
    $re_bse  = /wtfismyip\.com\/text/ ascii wide
    $re_bsf  = /api\.myip\.com/ ascii wide
    $re_bsg  = /ip\-api\.com\/line/ ascii wide

  condition:
    capa_pe_file and
    (
      $api_brt
      and $api_bru
      and $api_brv
      and (
        $re_brw
        or $re_brx
        or $re_bry
        or $re_brz
        or $re_bsa
        or $re_bsb
        or $re_bsc
        or $re_bsd
        or $re_bse
        or $re_bsf
        or $re_bsg
      )
    )
}