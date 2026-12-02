rule RLPack121BasicEditionaPLib : Ap0x
{
	meta:
		author="_pusher_"
		date = "2015-07"
	strings:
		$a0 = { 60 6A 40 68 00 10 00 00 68 00 00 08 00 6A 00 FF 95 ?? ?? 00 00 8B F8 57 8D 9D ?? ?? 00 00 8D 85 ?? ?? 00 00 57 50 FF D3 83 C4 08 03 C7 EB 01 48 80 38 00 74 FA 2B C7 40 8B C8 8B F7 8D BD ?? ?? 00 00 F3 A4 5F 68 00 40 00 00 68 00 00 08 00 57 FF 95 ?? ?? 00 00 61 C3 }

	condition:
		$a0 and aPLib
}