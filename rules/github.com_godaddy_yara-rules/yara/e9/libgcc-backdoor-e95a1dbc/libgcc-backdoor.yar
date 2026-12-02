rule libgcc_backdoor {
    strings:
                                                                                                                                                
                $decode_fn = { 89C8C1F81FC1E81C8D140183E20F29C20FB682????????30041983C10139F175DF }
        $decryption_key = "BB2FA36AAA9541F0"
        $function1 = "exec_packet"
        $function2 = "build_udphdr"
        $function3 = "build_tcphdr"
        $function4 = "http_download_mem"
        $function5 = "daemon_get_kill_process"


    condition:
        IsElfFile and ($decode_fn or $decryption_key or all of ($function*))
}