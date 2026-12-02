rule capa_send_ICMP_echo_request: CAPA C0014_002 {
  meta:
    description  = "send ICMP echo request (converted from capa rule)"
    namespace    = "communication/icmp"
    author       = "michael.hunhoff@fireeye.com"
    scope        = "function"
    mbc          = "Communication::ICMP Communication::Echo Request [C0014.002]"
    references   = "https://docs.microsoft.com/en-us/windows/win32/api/icmpapi/"
    hash         = "al-khaser_x86.exe_:0x449510"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/communication/icmp/send-icmp-echo-request.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $api_bqb = /\bIcmpSendEcho(A|W)?\b/ ascii wide
    $api_bqc = /\bIcmpSendEcho2(A|W)?\b/ ascii wide
    $api_bqd = /\bIcmpSendEcho2Ex(A|W)?\b/ ascii wide
    $api_bqe = /\bIcmp6SendEcho2(A|W)?\b/ ascii wide

  condition:
    capa_pe_file and
    (
      (
        $api_bqb
        or $api_bqc
        or $api_bqd
        or $api_bqe
      )
    )
}