rule macho_ui_swiftui {
  meta:
    description = "Identify *OS executable built w/ SwiftUI"
    author      = "@shellcromancer"
    version     = "0.1"
    date        = "2023.01.28"
    reference   = "https://blog.timac.org/2022/0818-state-of-appkit-catalyst-swiftui-mac/"
    DaysofYARA  = "28/100"

  strings:
    $framework = "/System/Library/Frameworks/SwiftUI.framework/Versions/A/SwiftUI"
    $symbol    = "s7SwiftUI3AppPAAE4mainyyFZ"

  condition:
    BINARYALERT_Macho_PRIVATE and
    any of them
}