rule _macho
{
    meta:
        reference = "http://pastebin.com/2W0tyUAF"
        reference2 = "https://sentinelone.com/blogs/analysis-ios-guiinject-adware-library/"

    strings:
        $macho1 = { CE FA ED FE }           $macho2 = { CF FA ED FE }           $macho3 = { FE ED FA CE }           $macho4 = { FE ED FA CF }    
    condition:
        for any of ( $macho* ) : ( $ at 0 ) or _fat
}