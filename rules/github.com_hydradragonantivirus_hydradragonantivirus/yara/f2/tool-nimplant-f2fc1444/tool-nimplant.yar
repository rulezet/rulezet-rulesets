rule tool_nimplant {
  meta:
    description = "Identify the Nimplan binary based off strings in their blog."
    author      = "@shellcromancer <root@shellcromancer.io>"
    version     = "0.1"
    date        = "2023-01-03"
    reference   = "https://casvancooten.com/posts/2021/08/building-a-c2-implant-in-nim-considerations-and-lessons-learned/#introducing-nimplant---a-lightweight-implant-and-c2-framework"
    DaysofYARA  = "3/100"

  strings:
    $name = "nimplant" nocase

    $str0 = "Invalid number of arguments received. Usage: 'reg [query|add] [path] <optional: key> <optional: value>'"
    $str1 = "Invalid registry. Only 'HKCU' and 'HKLM' are supported"
    $str2 = "Unknown reg command. Please use 'reg query' or 'reg add' followed by the path (and value when adding a key)."
    $str3 = "Invalid number of arguments received. Usage: 'upload [local file] [optional: remote file]'."
    $str4 = "Something went wrong uploading the file (Nimplant did not receive response from staging server '"

  condition:
    lang_nim and
    (
      $name or
      3 of ($str*)
    )
}