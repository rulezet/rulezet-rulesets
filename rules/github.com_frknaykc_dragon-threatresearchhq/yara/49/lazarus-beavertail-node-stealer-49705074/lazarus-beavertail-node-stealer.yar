rule Lazarus_BeaverTail_Node_Stealer {
    meta:
        author = "Dragon Threat Intelligence"
        description = "Detects BeaverTail JavaScript/Node.js infostealer targeting developer crypto wallets"
        actor = "Lazarus Group / Diamond Sleet"
        date = "2026-03-24"
        reference = "https://www.mandiant.com"
        threat_level = "Critical"
    strings:
                $w1 = "nkbihfbeogaeaoehlefnkodbefgpgknn" ascii         $w2 = "bfnaelmomeimihpmgjnjophhpkkoljpa" ascii         $w3 = "fnjhmkhhmkbjkkabndcnnogagogbneec" ascii         $w4 = "hnfanklipfeclhaigbephaecgmfdmpli" ascii         
                $env1 = "process.env" ascii
        $env2 = "AWS_SECRET_ACCESS_KEY" ascii
        $post = "http.request" ascii
    condition:
        filesize < 1MB and (2 of ($w*)) and (2 of ($env*)) and $post
}