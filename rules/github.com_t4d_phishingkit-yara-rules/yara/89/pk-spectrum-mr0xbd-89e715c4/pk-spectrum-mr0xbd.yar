rule PK_Spectrum_Mr0xBD : Spectrum
{
    meta:
        description = "Phishing Kit impersonating Spectrum"
        licence = "AGPL-3.0"
        author = "Thomas 'tAd' Damonneville"
        reference = ""
        date = "2026-09-28"
        comment = "Phishing Kit - Spectrum - 'Mr0xBD'"

    strings:
                $zip_file = { 50 4b 03 04 }
                $spec_file = "7QIRuTV1ld.php"
        $spec_file2 = "bank.html"
        $spec_file3 = "done.html"
	    $spec_file4 = "process-bank.php"

    condition:
                uint32(0) == 0x04034b50 and
                $zip_file and
                all of ($spec_file*)
}