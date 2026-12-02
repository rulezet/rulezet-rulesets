rule macos_biter_second_stage: adware {
  meta:
    description = "MACOS.ADLOAD"

  strings:
    $import_1 = "_IORegistryEntryFromPath"
    $import_2 = "_kIOMasterPortDefault"
    $import_3 = "_DASessionCreate"
    $import_4 = "_DADiskCreateFromVolumePath"
    $import_5 = "_time"
    $import_6 = "_gethostuuid"
    $import_7 = "_getxattr"
    $import_8 = "_iconv"

    $string_1  = "failed malloc"
    $string_2  = ".cloudfront.net/"
    $string_3  = "s3.amazonaws.com/"
    $string_4  = "/Contents/MacOS/* && open -a \""
    $string_5  = "\" \"/Volumes/Player\""
    $string_6  = "An error occurred"
    $string_7  = "please close and try again"
    $string_8  = "cloudfront.net/sd/?c=yWRybQ==&u="
    $string_9  = "&s=$session_guid&o="
    $string_10 = "com.apple.metadata:kMDItemWhereFroms"
    $string_11 = "chmod 77"
    $string_12 = "/tmp/ins"

  condition:
    BINARYALERT_Macho_PRIVATE and filesize < 500KB and 6 of ($import*) and 9 of ($string*)
}