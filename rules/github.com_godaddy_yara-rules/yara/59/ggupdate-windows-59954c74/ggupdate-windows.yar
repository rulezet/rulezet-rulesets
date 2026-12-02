rule ggupdate_windows {
    meta:
        description = "ggupdate.exe keylogger (Windows)"

    strings:
                        $s1 = "Les Blues"
        $s2 = "lesblues.exe"
        $s3 = "Boodled8"
        $s4 = "Misexplain6"
        $s5 = "lesblues"
        $s6 = "Sniffs5"
        $s7 = "Oneiromancy"
        $s8 = "Lophtcrack" ascii wide

    condition:
        IsPeFile and 3 of them
}