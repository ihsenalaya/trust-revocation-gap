// SPDX-License-Identifier: Apache-2.0
package fence32

// The controlled source already signs statement.reason in 3.1. Bind that field
// to the actual issuing scope and distinguish a renewal from explicit consent.
func (c Config) Reason(ata, work, intent string) (string, error) {
	if !c.valid() || !id.MatchString(ata) || !id.MatchString(work) || ata == work ||
		(intent != "grant" && intent != "renew" && intent != "revoke") {
		return "", Err
	}
	return "TRG32/v1:" + c.ScopeHash() + ":" + ata + ":" + work + ":" + intent, nil
}

func (c Config) Accept(ata, work, status, reason string, renewable bool) bool {
	match := func(intent string) bool { v, e := c.Reason(ata, work, intent); return e == nil && v == reason }
	switch status {
	case "trusted":
		return match("grant") || (renewable && match("renew"))
	case "revoked":
		return match("revoke")
	default:
		return false
	}
}
