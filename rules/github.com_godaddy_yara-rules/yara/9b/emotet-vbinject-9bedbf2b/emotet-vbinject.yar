rule emotet_vbinject {
    strings:
                $overlay = { BC4F626B1602B4C72F272F597BB633B1 }
        $pdb = { 433A5C55736572735C4D5C4465736B746F705C737475627372635C42475C52656C656173655C42472E70646200 }

                $signature1 = "Ln15vg7sJn47WWEu8" ascii wide
        $signature2 = "6LojxNhv15weO85g1Az48poUhg" ascii wide
        $signature3 = "Ln15vg7sJn47WWEu8"
        $signature4 = "6LojxNhv15weO85g1Az48poUhg"
        $signature5 = "2659443231247816597746"

                $compressed_pe_heade1r = "is)xrnnram canoot j"
        $compressed_pe_header2 = "rue%hn DOS fodd"

                        $epilogue = { 8B45088B55DC8BC85F5E5B89118B55E08951048B55E48951088B55E889510C8B4DEC64890D000000008BE55DC21000 }
    condition:
        IsPeFile and (any of them)
}