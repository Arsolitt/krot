package geoip

import (
	"strings"
	"testing"
)

const (
	baseRU    = "\x0a\x0e\x0a\x02RU\x12\x08\x0a\x04\xc0\x00\x02\x00\x10\x18"
	ipverseRU = `{"country":"Russia","countryCode":"RU","prefixes":{` +
		`"ipv4":["198.51.100.0/25"],"ipv6":["2001:db8:1::/48","2001:db8::1/128"]}}`
)

func TestReplaceRU(t *testing.T) {
	// An unknown list field embeds a decoy RU entry. The US entry has
	// the code after the CIDR and a non-minimal varint in an unknown field.
	const before = "\x22\x10" + baseRU + "\x0a\x11\x12\x08\x0a\x04\xcb\x00\x71\x00\x10\x18\x0a\x02US\x38\x81\x00"
	const after = "\x0a\x13\x0a\x07PRIVATE\x12\x08\x0a\x04\x0a\x00\x00\x00\x10\x08"
	// Independent wire fixture: 4-byte and 16-byte network-order addresses,
	// including a /128 prefix whose varint spans two bytes.
	const wantRU = "\x0a\x3b\x0a\x02RU" +
		"\x12\x08\x0a\x04\xc6\x33\x64\x00\x10\x19" +
		"\x12\x14\x0a\x10\x20\x01\x0d\xb8\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x10\x30" +
		"\x12\x15\x0a\x10\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x10\x80\x01"

	got, err := replaceRU([]byte(before+baseRU+after), []byte(ipverseRU))
	if err != nil {
		t.Fatal(err)
	}
	if want := before + wantRU + after; string(got) != want {
		t.Fatalf("geoip.dat = %x, want %x", got, want)
	}
}

func TestReplaceRURejectsBrokenDatabase(t *testing.T) {
	for name, base := range map[string]string{
		"missing RU":       "\x0a\x04\x0a\x02US",
		"duplicate RU":     baseRU + baseRU,
		"duplicate code":   baseRU + "\x0a\x08\x0a\x02RU\x0a\x02US",
		"truncated entry":  baseRU[:len(baseRU)-1],
		"truncated tag":    baseRU + "\x80",
		"wrong entry type": baseRU + "\x08\x01",
		"truncated code":   baseRU + "\x0a\x03\x0a\x02U",
		"truncated CIDR":   baseRU + "\x0a\x09\x0a\x02US\x12\x03\x0a\x04\x01",
		"bad prefix":       strings.Replace(baseRU, "\x10\x18", "\x10\x21", 1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := replaceRU([]byte(base), []byte(ipverseRU)); err == nil {
				t.Fatal("accepted broken geoip.dat")
			}
		})
	}
}

func TestReplaceRURejectsBadPrefixes(t *testing.T) {
	for name, change := range map[string][2]string{
		"wrong country": {"RU", "US"},
		"empty IPv4":    {`["198.51.100.0/25"]`, `[]`},
		"missing IPv6":  {"ipv6", "other"},
		"malformed":     {"198.51.100.0/25", "invalid"},
		"null":          {`"198.51.100.0/25"`, "null"},
		"IPv4 in IPv6":  {"2001:db8:1::/48", "192.0.2.0/24"},
		"IPv6 in IPv4":  {"198.51.100.0/25", "2001:db8::/32"},
		"mapped":        {"2001:db8:1::/48", "::ffff:192.0.2.0/120"},
		"host bits":     {"198.51.100.0/25", "198.51.100.1/25"},
		"default IPv4":  {"198.51.100.0/25", "0.0.0.0/0"},
		"default IPv6":  {"2001:db8:1::/48", "::/0"},
	} {
		t.Run(name, func(t *testing.T) {
			input := strings.Replace(ipverseRU, change[0], change[1], 1)
			if _, err := replaceRU([]byte(baseRU), []byte(input)); err == nil {
				t.Fatal("accepted invalid IPverse data")
			}
		})
	}
}
