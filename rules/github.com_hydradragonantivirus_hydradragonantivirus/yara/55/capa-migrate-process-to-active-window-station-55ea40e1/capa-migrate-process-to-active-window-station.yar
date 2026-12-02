rule capa_migrate_process_to_active_window_station: CAPA {
  meta:
    description  = "migrate process to active window station (converted from capa rule)"
    namespace    = "host-interaction/gui/window-station"
    author       = "william.ballenthin@fireeye.com"
    description  = "set process to the active window station so it can receive GUI events. commonly seen in keyloggers."
    scope        = "function"
    references   = "https://www.installsetupconfig.com/win32programming/windowstationsdesktops13_1.html"
    references   = "https://brianbondy.com/blog/100/understanding-windows-at-a-deeper-level-sessions-window-stations-and-desktops"
    references   = "https://cboard.cprogramming.com/windows-programming/144588-[win7]-setwindowshookex-windows-service-setthreaddesktop.html"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/nursery/migrate-process-to-active-window-station.yml"
    capa_nursery = "True"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $api_bgd = /\bOpenWindowStation(A|W)?\b/ ascii wide
    $str_bge = "winsta0" ascii wide
    $str_bgf = "WinSta0" ascii wide
    $api_bgg = /\bSetProcessWindowStation(A|W)?\b/ ascii wide
    $api_bgh = /\bOpenInputDesktop(A|W)?\b/ ascii wide
    $api_bgi = /\bSetThreadDesktop(A|W)?\b/ ascii wide

  condition:
    capa_pe_file and
    (
      $api_bgd
      and (
        $str_bge
        or $str_bgf
      )
      and $api_bgg
      and $api_bgh
      and $api_bgi
    )
}