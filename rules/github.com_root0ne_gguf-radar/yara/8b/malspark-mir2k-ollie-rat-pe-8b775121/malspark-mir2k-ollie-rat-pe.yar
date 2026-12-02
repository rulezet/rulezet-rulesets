rule Malspark_Mir2k_Ollie_RAT_PE {
    meta:
        description = "Detects the Mir2k / ollie Windows x64 RAT, RandomX miner, and bundled Tor implant carved from weaponized GGUF EOF overlays"
        author = "@Root0ne"
        date = "2026-11-26"
        severity = "critical"
    strings:
        $mz = { 4D 5A }
        $seed = "olliE-rx0-seed-2026-paris-intakelight" ascii
        $agent = "\"agent\":\"olliE/" ascii
        $log_path = "\\AppData\\Roaming\\ollie\\rat.log" ascii
        $conf_path = "/.config/ollie/rat.conf" ascii
        $cam = "ollie_cam.bmp" ascii
        $opsec = "C:/Users/MoH/socks.txt" ascii
        $phantom = "bfnaelmomeimhlpmgjnjophhpkkoljpa" ascii
        $metamask = "nkbihfbeogaeaoehlefnkodbefgpgknn" ascii
        $plugin = "rat_plugin_command" ascii
        $fod = "SoftwareClassesms-settingsShellOpencommand" ascii
    condition:
        $mz at 0 and (
            $seed or ($agent and $log_path) or ($opsec and ($cam or $plugin)) or
            (3 of ($log_path, $conf_path, $cam, $phantom, $metamask, $plugin, $fod))
        )
}