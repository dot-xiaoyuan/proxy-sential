package store

import "testing"

func TestChQuoteEscapesBackslashQuotesAndControlChars(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{name: "plain", in: "abc", want: "'abc'"},
		{name: "single_quote", in: "o'brien", want: `'o\'brien'`},
		{name: "backslash_then_quote_injection", in: `\' OR 1=1 -- `, want: `'\\\' OR 1=1 -- '`},
		{name: "trailing_backslash", in: `abc\`, want: `'abc\\'`},
		{name: "nul_and_newlines", in: "a\x00b\nc\rd", want: `'a\0b\nc\rd'`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := chQuote(tc.in); got != tc.want {
				t.Fatalf("chQuote(%q) = %s, want %s", tc.in, got, tc.want)
			}
		})
	}
}
