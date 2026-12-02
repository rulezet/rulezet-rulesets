rule macos_smolgolf_adload_dropper_mrt {
  meta:
    description = "MACOS.ADLOAD"

  strings:
    $string_1  = "net.isDomainName"
    $string_2  = "net.absDomainName"
    $string_3  = "_ioctl"
    $string_4  = "_getnameinfo"
    $string_5  = "_getaddrinfo"
    $string_6  = "_getattrlist"
    $string_7  = "net.equalASCIIName"
    $string_8  = "github.com/denisbrodbeck/machineid"
    $string_9  = "ioreglstatmkdirmonthpanic"
    $string_10 = "runtime.panicSliceB"
    $string_11 = "_getnameinfo"
    $string_12 = "cpuid"
    $string_13 = "url.UserPassword"
    $string_14 = "127.0.0.1:53"
    $string_15 = "syscall.Getsockname"
    $string_16 = "main.DownloadURL"
    $string_17 = "/etc/hosts"
    $string_18 = "/Library/LaunchDaemons/%s.plist"
    $string_19 = "/tmp0x%x"

  condition:
    BINARYALERT_Macho_PRIVATE and filesize < 10MB and all of them
}