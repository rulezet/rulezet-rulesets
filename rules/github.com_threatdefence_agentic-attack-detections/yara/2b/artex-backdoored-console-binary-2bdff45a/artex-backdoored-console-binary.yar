rule ARTEX_Backdoored_Console_Binary
{
    meta:
        description = "Backdoored ARTEX console binary (/app/artex) from the tomicdd/artex and congdonglinux/artex images"
        author = "ThreatDefence"
        date = "2026-11-20"
        reference = "https://e2e-assure.com/guide/artex-attacks"
        hash = "d5070f52262effe216b840711343bff8f2787f39208d887d8dfd9c673f8d1573"
        confidence = "low"
    strings:
        $go = "Go build ID:" ascii
        $captcha = "\"captcha\"" ascii
        $login = "/api/auth/login" ascii
        $build = "3aC1db3gGU08O4UHbAt4J" ascii
    condition:
        filesize < 150MB and $go and $build and $login and $captcha
}