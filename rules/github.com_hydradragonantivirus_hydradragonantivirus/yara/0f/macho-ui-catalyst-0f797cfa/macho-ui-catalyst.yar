rule macho_ui_catalyst {
  meta:
    description = "Identify *OS executable built w/ Mac Catalyst"
    author      = "@shellcromancer"
    version     = "0.1"
    date        = "2023.01.28"
    reference   = "https://blog.timac.org/2022/0818-state-of-appkit-catalyst-swiftui-mac/"
    DaysofYARA  = "28/100"

  strings:
    $framework = "/System/iOSSupport/System/Library/Frameworks/UIKit.framework/Versions/A/UIKit"
    $symbol    = "NSApplicationMain"

  condition:
    BINARYALERT_Macho_PRIVATE and
    any of them
}