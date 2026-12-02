rule sakula_packed_v3_1
{
    meta:
        description = "Sakula v3.1 packed shellcode"
        date = "2015-10-13"
        author = "Airbus Defence and Space Cybersecurity CSIRT - Yoann Francou"
        reference = "http://blog.airbuscybersecurity.com/post/2015/10/Malware-Sakula-Evolutions-%28Part-2/2%29"
    strings:
        $m1 = "AAAA"
        $m2 = "BBBB"
        $m3 = "CCCC"
    condition:
        IsPeFile and all of ($m*) and @m1 < @m2 and @m2 < @m3 and uint16(@m3+4) == 0x4d5a
}