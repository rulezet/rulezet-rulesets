rule UPX_Modified_Or_Inside
{
	meta:
		author="_pusher_"
		date = "2016-08"
		description = "UPX Signature likely wiped (was not found)"
	strings:
		$a0 = "UPX!" ascii nocase
	condition:
		(UPX_OEP_place) and 
					(							
		(
		not ($a0 in (0x1E0..0x3E0)) or
		not ( (uint8(@a0+0x07) >= 0x01) and (uint8(@a0+0x07) <= 0x0A) ) 
		) 		and not ($a0 at 0xB4)
		)
}