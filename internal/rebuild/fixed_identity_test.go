package rebuild

import (
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"
)

func testFixedIdentity() FixedIdentity {
	return FixedIdentity{
		HWID:        "0123456789abcdef",
		DeviceOS:    "Android",
		OSVersion:   "16",
		DeviceModel: "V2419A",
	}
}

func TestFixedIdentityConfiguration(t *testing.T) {
	cases := []struct {
		change     func(*FixedIdentity)
		name       string
		badField   string
		configured bool
	}{
		{func(i *FixedIdentity) { *i = FixedIdentity{} }, "disabled", "HWID", false},
		{func(i *FixedIdentity) { *i = FixedIdentity{UserAgent: "custom"} }, "agent only", "HWID", false},
		{func(i *FixedIdentity) { i.HWID = "" }, "missing HWID", "HWID", false},
		{func(i *FixedIdentity) { i.DeviceOS = "" }, "missing OS", "DeviceOS", false},
		{func(i *FixedIdentity) { i.OSVersion = "" }, "missing version", "OSVersion", false},
		{func(i *FixedIdentity) { i.DeviceModel = "" }, "missing model", "DeviceModel", false},
		{func(i *FixedIdentity) { i.DeviceModel = "Phone 16~" }, "spaces", "", true},
		{func(i *FixedIdentity) { i.UserAgent = "custom\tagent" }, "tab", "", true},
		{func(i *FixedIdentity) { i.HWID += "\r" }, "carriage return", "HWID", true},
		{func(i *FixedIdentity) { i.DeviceOS += "\n" }, "newline", "DeviceOS", true},
		{func(i *FixedIdentity) { i.OSVersion += "\x00" }, "null", "OSVersion", true},
		{func(i *FixedIdentity) { i.DeviceModel += "é" }, "non-ASCII", "DeviceModel", true},
		{func(i *FixedIdentity) { i.UserAgent = "agent\x7f" }, "delete", "UserAgent", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			identity := testFixedIdentity()
			tc.change(&identity)
			if got := identity.Configured(); got != tc.configured {
				t.Errorf("Configured() = %t, want %t", got, tc.configured)
			}
			err := identity.Validate()
			if tc.badField == "" {
				if err != nil {
					t.Errorf("Validate() error = %v", err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.badField) {
				t.Errorf("Validate() error = %v, want error naming %s", err, tc.badField)
			}
		})
	}
}

func TestFixedIdentityHeaders(t *testing.T) {
	even := time.Date(2026, time.December, 28, 23, 30, 0, 0, time.UTC)
	odd := even.Add(time.Hour)
	local := even.In(time.FixedZone("east", int(time.Hour.Seconds())))
	cases := []struct {
		now      time.Time
		name     string
		deviceOS string
		override string
		want     string
	}{
		{even, "even UTC day", "Android", "", "Happ/4.13.0/Android/17957588301671773647"},
		{odd, "odd UTC day", "Android", "", "Happ/4.13.0/Android/17957588301671773547"},
		{local, "UTC not local", "Other", "", "Happ/4.13.0/Other/17957588301671773647"},
		{odd, "explicit agent", "Android", "Custom/1.0 (Android 16)", "Custom/1.0 (Android 16)"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			identity := testFixedIdentity()
			identity.DeviceOS = tc.deviceOS
			identity.UserAgent = tc.override
			want := http.Header{
				"User-Agent":     {tc.want},
				"X-Hwid":         {"0123456789abcdef"},
				"X-Device-Os":    {tc.deviceOS},
				"X-Ver-Os":       {"16"},
				"X-Device-Model": {"V2419A"},
			}
			if got := identity.Headers(tc.now); !reflect.DeepEqual(got, want) {
				t.Errorf("Headers() = %v, want %v", got, want)
			}
		})
	}
}
