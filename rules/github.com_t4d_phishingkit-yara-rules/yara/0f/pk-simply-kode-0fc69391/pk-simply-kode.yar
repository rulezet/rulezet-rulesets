rule PK_Simply_kode : simply
{
    meta:
        description = "Phishing Kit impersonating simply.com"
        licence = "AGPL-3.0"
        author = "Thomas 'tAd' Damonneville"
        reference = ""
        date = "2026-09-28"
        comment = "Phishing Kit - simply.com - 'personal_kode'"

    strings:
                $zip_file = { 50 4b 03 04 }
                $spec_dir = "auth"
        $spec_dir2 = "panel"
                $spec_file = "alert.php"
        $spec_file2 = "password.php"
        $spec_file3 = "png_f528764d624db129b32c21fbca0cb8d6"
        $spec_file4 = "users.json"

    condition:
                uint32(0) == 0x04034b50 and
                $zip_file and
        all of ($spec_dir*) and 
                all of ($spec_file*)
}