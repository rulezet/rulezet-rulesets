rule capa_capture_microphone_audio: CAPA T1123 {
  meta:
    description  = "capture microphone audio (converted from capa rule)"
    namespace    = "collection/microphone"
    author       = "@_re_fox"
    scope        = "function"
    attack       = "Collection::Audio Capture [T1123]"
    hash         = "a70052c45e907820187c7e6bcdc7ecca"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/collection/microphone/capture-microphone-audio.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $api_brj = /\bmciSendString(A|W)?\b/ ascii wide
    $re_brk  = /\bopen/ nocase ascii wide
    $re_brl  = /waveaudio/ nocase ascii wide
    $re_brm  = /\brecord/ nocase ascii wide

  condition:
    capa_pe_file and
    (
      $api_brj
      and $re_brk
      and $re_brl
      and $re_brm
    )
}