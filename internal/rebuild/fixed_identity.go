package rebuild

import (
	"fmt"
	"net/http"
	"time"
)

const (
	happVersion     = "4.13.0"
	happVersionCode = "1773"
	happBuildStamp  = "1795758830167"
	happSuffix      = "47"
)

// FixedIdentity describes the device presented to the provider instead of the
// requesting client. Only UserAgent may be omitted on a configured identity.
type FixedIdentity struct {
	UserAgent   string
	HWID        string
	DeviceOS    string
	OSVersion   string
	DeviceModel string
}

// Configured reports whether all required device fields are present. It does
// not check header safety; callers must validate the configuration before use.
func (i FixedIdentity) Configured() bool {
	return i.HWID != "" && i.DeviceOS != "" && i.OSVersion != "" && i.DeviceModel != ""
}

// Validate checks required fields and restricts header values to printable
// ASCII and horizontal tabs. Errors identify the field without exposing it.
func (i FixedIdentity) Validate() error {
	fields := [...]struct{ name, value string }{
		{"HWID", i.HWID},
		{"DeviceOS", i.DeviceOS},
		{"OSVersion", i.OSVersion},
		{"DeviceModel", i.DeviceModel},
		{"UserAgent", i.UserAgent},
	}
	for _, field := range fields {
		if field.value == "" && field.name != "UserAgent" {
			return fmt.Errorf("fixed identity: %s is required", field.name)
		}
		for _, c := range field.value {
			if c != '\t' && (c < ' ' || c > '~') {
				return fmt.Errorf("fixed identity: %s contains an invalid header character", field.name)
			}
		}
	}
	return nil
}

// Headers returns a fresh set of provider headers for a validated identity.
// Without an explicit User-Agent, it follows Happ's Android format, whose
// parity digit depends on the UTC day of the month.
func (i FixedIdentity) Headers(now time.Time) http.Header {
	agent := i.UserAgent
	if agent == "" {
		parity := "5"
		if now.UTC().Day()%2 == 0 {
			parity = "6"
		}
		agent = "Happ/" + happVersion + "/" + i.DeviceOS + "/" + happBuildStamp + happVersionCode + parity + happSuffix
	}
	return http.Header{
		"User-Agent":     {agent},
		"X-Hwid":         {i.HWID},
		"X-Device-Os":    {i.DeviceOS},
		"X-Ver-Os":       {i.OSVersion},
		"X-Device-Model": {i.DeviceModel},
	}
}
