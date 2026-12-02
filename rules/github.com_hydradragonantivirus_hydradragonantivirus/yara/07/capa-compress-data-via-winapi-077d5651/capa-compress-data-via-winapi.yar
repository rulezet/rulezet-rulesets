rule capa_compress_data_via_WinAPI: CAPA T1560_002 C0024 {
  meta:
    description  = "compress data via WinAPI (converted from capa rule)"
    namespace    = "data-manipulation/compression"
    author       = "moritz.raabe@fireeye.com"
    scope        = "function"
    attack       = "Collection::Archive Collected Data::Archive via Library [T1560.002]"
    mbc          = "Data::Compress Data [C0024]"
    hash         = "638dcc3d37b3a574044233c9637d7288"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/data-manipulation/compression/compress-data-via-winapi.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $api_axj = /\bRtlDecompressBuffer(A|W)?\b/ ascii wide
    $str_axk = "RtlDecompressBuffer" ascii wide
    $api_axl = /\bRtlDecompressBufferEx(A|W)?\b/ ascii wide
    $str_axm = "RtlDecompressBufferEx" ascii wide
    $api_axn = /\bRtlDecompressBufferEx2(A|W)?\b/ ascii wide
    $str_axo = "RtlDecompressBufferEx2" ascii wide
    $api_axp = /\bRtlCompressBuffer(A|W)?\b/ ascii wide
    $str_axq = "RtlCompressBuffer" ascii wide
    $api_axr = /\bRtlCompressBufferLZNT1(A|W)?\b/ ascii wide
    $str_axs = "RtlCompressBufferLZNT1" ascii wide

  condition:
    capa_pe_file and
    (
      $api_axj
      or $str_axk
      or $api_axl
      or $str_axm
      or $api_axn
      or $str_axo
      or $api_axp
      or $str_axq
      or $api_axr
      or $str_axs
    )
}