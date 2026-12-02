rule capa_enumerate_gui_resources: CAPA HOST_INTERACTION GUI FUNCTION T1010 {
  meta:
    description  = "enumerate gui resources (converted from capa rule)"
    namespace    = "host-interaction/gui"
    author       = "johnk3r"
    scope        = "function"
    attack       = "Discovery::Application Window Discovery [T1010]"
    hash         = "5e6764534b3a1e4d3abacc4810b6985d"
    hash         = "a74ee8200aace7d19dee79871bbf2ed3"
    hash         = "74fa32d2b277f583010b692a3f91b627"
    hash         = "021f49678cd633dc8cf99c61b3af3dda"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/host-interaction/gui/enumerate-gui-resources.yml"
    date         = "2021-05-25"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $api_aot = /\bEnumResourceTypes(A|W)?\b/ ascii wide
    $api_aou = /\bEnumWindowStations(A|W)?\b/ ascii wide
    $api_aov = /\bEnumDesktops(A|W)?\b/ ascii wide
    $api_aow = /\bEnumWindows(A|W)?\b/ ascii wide

  condition:
    capa_pe_file and
    (
      $api_aot
      or $api_aou
      or $api_aov
      or $api_aow
    )
}