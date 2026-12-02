rule capa_capture_screenshot_in_Go: CAPA COLLECTION SCREENSHOT FILE T1113 E1113_m01 {
  meta:
    description  = "capture screenshot in Go (converted from capa rule)"
    namespace    = "collection/screenshot"
    description  = "Detects screenshot capability via WinAPI for Go files."
    scope        = "file"
    attack       = "Collection::Screen Capture [T1113]"
    mbc          = "Collection::Screen Capture::WinAPI [E1113.m01]"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/nursery/capture-screenshot-in-go.yml"
    capa_nursery = "True"
    date         = "2021-05-25"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $file_str_cey = "syscall.NewLazyDLL" ascii wide      $file_re_cez  = /user32.dll/ ascii wide
    $file_re_cfa  = /GetWindowDC/ ascii wide
    $file_re_cfb  = /GetDC/ ascii wide
    $file_re_cfc  = /gdi32.dll/ ascii wide
    $file_re_cfd  = /BitBlt/ ascii wide
    $file_re_cfe  = /GetDIBits/ ascii wide
    $file_re_cff  = /CreateCompatibleDC/ ascii wide

  condition:
    capa_pe_file and
    (
      capa_compiled_with_Go

      and (
        $file_str_cey
        and (
          (
            $file_re_cez
            and (
              $file_re_cfa
              or $file_re_cfb
            )
          )
          or (
            $file_re_cfc
            and (
              $file_re_cfd
              or $file_re_cfe
            )
          )
        )
        and $file_re_cff
      )
    )
}