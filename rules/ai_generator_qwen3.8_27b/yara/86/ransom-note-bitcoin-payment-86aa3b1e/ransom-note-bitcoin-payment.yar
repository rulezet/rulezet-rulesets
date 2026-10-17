rule Ransom_Note_Bitcoin_Payment
{
    meta:
        description = "Detects ransom notes containing encryption claims and Bitcoin payment instructions"
        author = "Rulezet AI Generator"
        uuid = "86aa3b1e-8e89-4539-a4a7-b025e9a7ebca"

    strings:
        $encrypted = "your files have been encrypted" ascii wide nocase
        $btc_addr = /(bc1|[13])[a-km-zA-HJ-NP-Z1-9]{25,34}/
        $payment = /(pay|send|transfer|wallet|address|bitcoin|btc)/i

    condition:
        $encrypted and ($btc_addr or $payment)
}