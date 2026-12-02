rule ggupdate_linux {
    meta:
        description = "ggupdate keylogger (Linux)"

    strings:
                $s1 = "%s.Identifier"
        $s2 = "0:%llu:%s;"
        $s3 = "%s%.2d-%.2d-%.4d"
        $s4 = "[%s] - [%.2d/%.2d/%d %.2d:%.2d:%.2d]"

    condition:
        IsElfFile and 3 of them
}