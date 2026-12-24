// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 kaber420

package totp

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"

	"rsc.io/qr"
)

// BuildOTPAuthURI returns an otpauth:// URI compatible with Google Authenticator.
func BuildOTPAuthURI(username, issuer, secret string) string {
	label := url.PathEscape(issuer + ":" + username)
	q := url.Values{}
	q.Set("secret", strings.TrimSpace(secret))
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", "6")
	q.Set("period", "30")
	return fmt.Sprintf("otpauth://totp/%s?%s", label, q.Encode())
}

// GenerateQRDataURL encodes a URI as a PNG data URL in pure Go.
func GenerateQRDataURL(uri string) (string, error) {
	code, err := qr.Encode(uri, qr.M)
	if err != nil {
		return "", err
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(code.PNG()), nil
}

// VerifyTOTP validates a 6-digit RFC 6238 TOTP code within +/- skew 30-second windows.
func VerifyTOTP(base32Secret string, code string, now time.Time, skew int) bool {
	code = strings.TrimSpace(code)
	if len(code) != 6 {
		return false
	}

	normalized := strings.ToUpper(strings.TrimSpace(base32Secret))
	normalized = strings.TrimRight(normalized, "=")
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(normalized)
	if err != nil || len(key) == 0 {
		return false
	}

	step := now.Unix() / 30
	for offset := -skew; offset <= skew; offset++ {
		if generateCode(key, step+int64(offset)) == code {
			return true
		}
	}
	return false
}

func generateCode(key []byte, counter int64) string {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(counter))
	mac := hmac.New(sha1.New, key)
	mac.Write(buf[:])
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	bin := (uint32(sum[offset])&0x7f)<<24 |
		(uint32(sum[offset+1])&0xff)<<16 |
		(uint32(sum[offset+2])&0xff)<<8 |
		(uint32(sum[offset+3]) & 0xff)
	return fmt.Sprintf("%06d", bin%1000000)
}
