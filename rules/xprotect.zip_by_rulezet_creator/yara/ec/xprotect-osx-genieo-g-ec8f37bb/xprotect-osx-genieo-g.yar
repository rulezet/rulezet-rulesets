rule XProtect_OSX_Genieo_G
{
    meta:
        description = "OSX.Genieo.G"

    strings:        
        $a1 = {67 65 74 53 61 66 61 72 69 48 69 73 74 6F 72 79}
        $a2 = {69 6E 73 74 61 6C 6C 2F 67 65 74 5F 73 69 6E 67 6C 65 5F 62 72 6F 77 73 65 72 3F 73 65 73 73 69 6F 6E 5F 69 64 3D 25 40 26 65 6D 69 64 3D 25 40 26 6F 73 5F 76 65 72 73 69 6F 6E 3D 25 40 25 40 26 64 6F 77 6E 6C 6F 61 64 5F 75 72 6C}
        $a3 = {41 70 70 49 6E 73 74 61 6C 6C 65 72}
        
    condition:
        Macho and filesize < 2000000 and
        (all of ($a*))
}