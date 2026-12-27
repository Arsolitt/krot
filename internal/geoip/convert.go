package geoip

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"unicode/utf8"

	"google.golang.org/protobuf/encoding/protowire"
)

// Xray GeoIPList.entry, GeoIP.{country_code,cidr} and CIDR.{ip,prefix}.
const (
	entryField  = 1
	codeField   = 1
	cidrField   = 2
	ipField     = 1
	prefixField = 2
	ruCode      = "RU"
)

// replaceRU splices one entry into the original wire stream, retaining even
// unknown fields and the original encoding of every other category.
func replaceRU(base, ipverse []byte) ([]byte, error) {
	ru, err := encodeRU(ipverse)
	if err != nil {
		return nil, err
	}

	var before, after []byte
	for rest := base; len(rest) > 0; {
		field, n, err := nextField(rest)
		if err != nil {
			return nil, err
		}
		start := len(base) - len(rest)
		rest = rest[n:]
		if field.number != entryField {
			continue
		}
		code, err := entryCode(field.data)
		if err != nil {
			return nil, err
		}
		if code != ruCode {
			continue
		}
		if before != nil {
			return nil, errors.New("duplicate RU entry in geoip.dat")
		}
		before, after = base[:start], rest
	}
	if before == nil {
		return nil, errors.New("missing RU entry in geoip.dat")
	}

	out := make([]byte, 0, len(before)+protowire.SizeTag(entryField)+protowire.SizeBytes(len(ru))+len(after))
	out = append(out, before...)
	out = protowire.AppendTag(out, entryField, protowire.BytesType)
	out = protowire.AppendBytes(out, ru)
	return append(out, after...), nil
}

type wireField struct {
	data   []byte
	value  uint64
	number int32
	kind   protowire.Type
}

func nextField(raw []byte) (wireField, int, error) {
	num, kind, tagLen := protowire.ConsumeTag(raw)
	if tagLen < 0 || !num.IsValid() {
		return wireField{}, 0, errors.New("invalid geoip.dat tag")
	}
	field := wireField{number: int32(num), kind: kind}
	var n int
	switch kind {
	case protowire.BytesType:
		field.data, n = protowire.ConsumeBytes(raw[tagLen:])
	case protowire.VarintType:
		field.value, n = protowire.ConsumeVarint(raw[tagLen:])
	case protowire.Fixed32Type, protowire.Fixed64Type, protowire.StartGroupType:
		n = protowire.ConsumeFieldValue(num, kind, raw[tagLen:])
	case protowire.EndGroupType:
		return wireField{}, 0, errors.New("unexpected end group in geoip.dat")
	default:
		return wireField{}, 0, errors.New("invalid geoip.dat wire type")
	}
	if n < 0 {
		return wireField{}, 0, fmt.Errorf("invalid geoip.dat field: %w", protowire.ParseError(n))
	}
	return field, tagLen + n, nil
}

func entryCode(entry []byte) (string, error) {
	var code string
	for len(entry) > 0 {
		field, n, err := nextField(entry)
		if err != nil {
			return "", err
		}
		switch field.number {
		case codeField:
			if code != "" || len(field.data) == 0 || !utf8.Valid(field.data) {
				return "", errors.New("invalid geoip.dat country code")
			}
			code = string(field.data)
		case cidrField:
			if err := validateCIDR(field.data); err != nil {
				return "", err
			}
		}
		entry = entry[n:]
	}
	if code == "" {
		return "", errors.New("missing geoip.dat country code")
	}
	return code, nil
}

func validateCIDR(raw []byte) error {
	var addr netip.Addr
	var bits uint64
	for len(raw) > 0 {
		field, n, err := nextField(raw)
		if err != nil {
			return err
		}
		switch field.number {
		case ipField:
			addr, _ = netip.AddrFromSlice(field.data)
		case prefixField:
			if field.kind != protowire.VarintType {
				return errors.New("invalid geoip.dat prefix field")
			}
			bits = field.value
		}
		raw = raw[n:]
	}
	const maxBits = 128
	if !addr.IsValid() || bits > maxBits || int(bits) > addr.BitLen() {
		return errors.New("invalid geoip.dat CIDR")
	}
	return nil
}

func encodeRU(raw []byte) ([]byte, error) {
	var data struct {
		CountryCode string `json:"countryCode"`
		Prefixes    struct {
			IPv4 []netip.Prefix `json:"ipv4"`
			IPv6 []netip.Prefix `json:"ipv6"`
		} `json:"prefixes"`
	}
	if err := json.Unmarshal(raw, &data); err != nil {
		return nil, fmt.Errorf("decode IPverse RU: %w", err)
	}
	if data.CountryCode != ruCode || len(data.Prefixes.IPv4) == 0 || len(data.Prefixes.IPv6) == 0 {
		return nil, errors.New("expected IPverse RU with both IPv4 and IPv6 prefixes")
	}

	// Each CIDR has three one-byte tags, two lengths, the address and a
	// one- or two-byte prefix length. Reuse the nested message buffer.
	const maxIPv4, maxIPv6 = 10, 23
	entry := make([]byte, 0, protowire.SizeTag(codeField)+protowire.SizeBytes(len(ruCode))+
		maxIPv4*len(data.Prefixes.IPv4)+maxIPv6*len(data.Prefixes.IPv6))
	entry = protowire.AppendTag(entry, codeField, protowire.BytesType)
	entry = protowire.AppendString(entry, ruCode)
	var buf [maxIPv6]byte
	for _, family := range []struct {
		prefixes []netip.Prefix
		ipv4     bool
	}{
		{data.Prefixes.IPv4, true},
		{data.Prefixes.IPv6, false},
	} {
		for _, p := range family.prefixes {
			bits := p.Bits()
			if bits <= 0 || p != p.Masked() || p.Addr().Is4In6() || p.Addr().Is4() != family.ipv4 {
				return nil, fmt.Errorf("invalid or misplaced IPverse prefix %s", p)
			}
			cidr := protowire.AppendTag(buf[:0], ipField, protowire.BytesType)
			cidr = protowire.AppendBytes(cidr, p.Addr().AsSlice())
			cidr = protowire.AppendTag(cidr, prefixField, protowire.VarintType)
			cidr = protowire.AppendVarint(cidr, uint64(bits))
			entry = protowire.AppendTag(entry, cidrField, protowire.BytesType)
			entry = protowire.AppendBytes(entry, cidr)
		}
	}
	return entry, nil
}
