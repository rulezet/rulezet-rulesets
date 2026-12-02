rule WaterBug_ComRat 
{
    meta:
        description = "Symantec Waterbug Attack - ComRat Trojan"
        author = "Symantec Security Response"
        date = "22.01.2015"
        reference = "http://t.co/rF35OaAXrl"    

    strings:
        $e = { 89 A8 ?? 00 00 00 68 ?? 00 00 00 56 FF D7 8B }
        $f = { 00 00 48 89 ?? ?? 03 00 00 48 8B }
    
    condition:
        IsPeFile and (#e > 15 or #f > 30)
}