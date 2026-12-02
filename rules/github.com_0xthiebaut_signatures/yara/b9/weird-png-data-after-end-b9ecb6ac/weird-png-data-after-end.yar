rule weird_png_data_after_end: TESTING WEIRD T1027 T1027_003 {
    meta:
        id = "B6qzTNn5O3u7peuIgFwSO"
        fingerprint = "9aacd62b49ab6c51b9483329c699e72690da0152b6a191c950b4ae01dd9bc7e4"
        version = "1.2"
        creation_date = "2023-03-23"
        first_imported = "2023-03-23"
        last_modified = "2023-03-23"
        status = "TESTING"
        sharing = "TLP:WHITE"
        source = "THIEBAUT.DEV"
        author = "Maxime THIEBAUT (@0xThiebaut)"
        description = "Detects data suspiciously located after a PNG's end header"
        category = "INFO"
        mitre_att = "T1027.003"
        reference = "https://isc.sans.edu/diary/Windows+11+Snipping+Tool+Privacy+Bug+Inspecting+PNG+Files/29660"
        reference = "https://www.bleepingcomputer.com/news/microsoft/windows-11-snipping-tool-privacy-bug-exposes-cropped-image-content/"

    strings:
        $chunk_IEND = {00 00 00 00 49 45 4E 44}
        $types = /PLTE|IDAT|bKGD|cHRM|dSIG|eXIf|gAMA|hIST|iCCP|iTXt|pHYs|sBIT|sPLT|sRGB|sTER|tEXt|tIME|tRNS|zTXt/

    condition:
                uint32(0) == 0x474e5089 and uint32(4) == 0x0a1a0a0d
                and uint32(8) == 0x0d000000 and uint32(12) == 0x52444849
                and for any i in (1..#types): (
                        $chunk_IEND at (uint32be(@types[i]-4) + @types[i] + 0x08) and
                        (uint32be(@types[i]-4) + @types[i] + 0x14) < filesize
        )
}