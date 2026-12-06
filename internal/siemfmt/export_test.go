package siemfmt

// CEFHeaderForTest and CEFValueForTest expose the escaping functions to the
// tests.
func CEFHeaderForTest(s string) string { return cefHeader(s) }
func CEFValueForTest(s string) string  { return cefValue(s) }
