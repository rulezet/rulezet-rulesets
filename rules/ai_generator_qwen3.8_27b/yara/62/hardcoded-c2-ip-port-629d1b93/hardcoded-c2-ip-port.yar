rule Hardcoded_C2_IP_Port
{
    meta:
        description = "Detects hardcoded IP addresses followed by common C2 ports 4444 or 8080"
        author = "Rulezet AI Generator"

    strings:
        $ip_port_4444 = /\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}:4444\b/
        $ip_port_8080 = /\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}:8080\b/

    condition:
        any of them
}