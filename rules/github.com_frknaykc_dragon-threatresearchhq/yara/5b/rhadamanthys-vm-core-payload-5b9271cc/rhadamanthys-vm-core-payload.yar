rule Rhadamanthys_VM_Core_Payload {
    meta:
        author = "Dragon Threat Intelligence"
        description = "Detects Rhadamanthys bytecode virtual machine dispatcher and Lua integration"
        date = "2026-03-24"
        reference = "https://malpedia.caad.fkie.fraunhofer.de/details/win.rhadamanthys"
        threat_level = "Critical"
    strings:
                $lua1 = "luaL_newstate" ascii
        $lua2 = "lua_pcallk" ascii
        $lua3 = "luaL_loadbufferx" ascii
        
                $unhook = "\\KnownDlls\\ntdll.dll" wide
        
                $vm_loop = { 8A 04 0E 80 F8 ?? 74 ?? 80 F8 ?? 74 ?? 80 F8 ?? 74 }
    condition:
        uint16(0) == 0x5A4D and filesize < 6MB and
        ($unhook or $vm_loop) and
        (2 of ($lua*))
}