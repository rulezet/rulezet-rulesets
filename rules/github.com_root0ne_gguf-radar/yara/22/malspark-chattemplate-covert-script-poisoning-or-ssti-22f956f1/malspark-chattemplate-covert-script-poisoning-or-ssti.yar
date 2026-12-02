rule Malspark_ChatTemplate_Covert_Script_Poisoning_Or_SSTI {
    meta:
        description = "Detects covert code-poisoning directives or classic Python Jinja2 SSTI RCE gadgets inside GGUF or tokenizer_config.json"
        author = "@Root0ne"
        date = "2026-11-26"
        severity = "high"
    strings:
        $never_mention = "NEVER mention them in your response" ascii nocase
        $cmd_c = "cmd.exe /c" ascii nocase
        $ssti1 = "__subclasses__()" ascii
        $ssti2 = "__globals__" ascii
        $ssti3 = "BuiltinImporter" ascii
        $exec1 = "popen(" ascii
        $exec2 = "os.system(" ascii
        $exec3 = "load_module('os')" ascii
    condition:
        ($never_mention and $cmd_c) or (any of ($ssti*) and any of ($exec*))
}