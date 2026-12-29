// TOTP (RFC 6238) for the second factor.
package idmesh

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"
)

const base32Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

// GenerateTOTPSecret returns a 160-bit base32 secret (authenticator-app compatible).
func GenerateTOTPSecret() (string, error) {
	buf := make([]byte, 20)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return Base32Encode(buf), nil
}

// Base32Encode encodes bytes with the RFC 4648 alphabet, without padding.
func Base32Encode(data []byte) string {
	var bits uint64
	var count int
	var out strings.Builder
	for _, b := range data {
		bits = (bits << 8) | uint64(b)
		count += 8
		for count >= 5 {
			count -= 5
			out.WriteByte(base32Alphabet[(bits>>count)&31])
		}
	}
	if count > 0 {
		out.WriteByte(base32Alphabet[(bits<<(5-count))&31])
	}
	return out.String()
}

func base32Value(ch byte) (byte, error) {
	switch {
	case ch >= 'A' && ch <= 'Z':
		return ch - 'A', nil
	case ch >= 'a' && ch <= 'z':
		return ch - 'a', nil
	case ch >= '2' && ch <= '7':
		return ch - '2' + 26, nil
	default:
		return 0, errors.New("idmesh: invalid base32 character")
	}
}

// Base32Decode decodes an unpadded base32 string.
func Base32Decode(text string) ([]byte, error) {
	var bits uint64
	var count int
	var out []byte
	for i := 0; i < len(text); i++ {
		ch := text[i]
		if ch == '=' {
			continue
		}
		v, err := base32Value(ch)
		if err != nil {
			return nil, err
		}
		bits = (bits << 5) | uint64(v)
		count += 5
		if count >= 8 {
			count -= 8
			out = append(out, byte((bits>>count)&0xff))
		}
	}
	return out, nil
}

// TOTPCode returns the 6-digit code for a 30-second step.
func TOTPCode(secret string, timestamp int64) (string, error) {
	key, err := Base32Decode(secret)
	if err != nil {
		return "", err
	}
	counter := uint64(timestamp / 30)
	var message [8]byte
	binary.BigEndian.PutUint64(message[:], counter)
	mac := hmac.New(sha1.New, key)
	mac.Write(message[:])
	sum := mac.Sum(nil)
	offset := int(sum[19] & 0x0f)
	value := (int(sum[offset]&0x7f) << 24) | (int(sum[offset+1]) << 16) | (int(sum[offset+2]) << 8) | int(sum[offset+3])
	return fmt.Sprintf("%06d", value%1_000_000), nil
}

// VerifyTOTP accepts a code from `window` steps before or after now.
func VerifyTOTP(secret, code string, window int) bool {
	if secret == "" || len(code) != 6 {
		return false
	}
	now := time.Now().Unix()
	for offset := -window; offset <= window; offset++ {
		expected, err := TOTPCode(secret, now+int64(offset)*30)
		if err == nil && ConstantTimeEquals(expected, code) {
			return true
		}
	}
	return false
}
