rule RuleReference {
	strings:
		$hello = "hello"
	
	condition:
		$hello and IsPeFile
}