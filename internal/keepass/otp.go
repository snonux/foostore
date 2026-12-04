package keepass

import (
	"context"
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // RFC 6238 default algorithm
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"hash"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// totpConfig is a parsed TOTP setup (RFC 6238).
type totpConfig struct {
	secret []byte
	digits int
	period int64
	newH   func() hash.Hash
}

// OTP computes the current TOTP code for the entry at description from its
// "otp" attribute (an otpauth:// URI as written by KeePassXC, or a bare
// base32 secret with the RFC defaults). It returns the code and the number of
// seconds it stays valid.
func (b *Backend) OTP(ctx context.Context, description string, now time.Time) (string, int, error) {
	raw, err := b.Field(ctx, description, otpField)
	if err != nil {
		return "", 0, err
	}
	if strings.TrimSpace(raw) == "" {
		return "", 0, fmt.Errorf("keepass otp: entry %q has no OTP secret (add an \"OTP:\" line with edit)", description)
	}
	cfg, err := parseTOTP(raw)
	if err != nil {
		// The parse error is deliberately not wrapped with the raw value:
		// it is a secret.
		return "", 0, fmt.Errorf("keepass otp: entry %q: %w", description, err)
	}
	code := totpCode(cfg, now.Unix())
	remaining := int(cfg.period - now.Unix()%cfg.period)
	return code, remaining, nil
}

// parseTOTP accepts an otpauth://totp/... URI or a bare base32 secret.
func parseTOTP(raw string) (totpConfig, error) {
	raw = strings.TrimSpace(raw)
	cfg := totpConfig{digits: 6, period: 30, newH: sha1.New}
	secret := raw
	if strings.HasPrefix(strings.ToLower(raw), "otpauth://") {
		u, err := url.Parse(raw)
		if err != nil {
			return cfg, fmt.Errorf("malformed otpauth URI")
		}
		if !strings.EqualFold(u.Host, "totp") {
			return cfg, fmt.Errorf("only TOTP is supported, not %q", u.Host)
		}
		q := u.Query()
		secret = q.Get("secret")
		if err := applyTOTPParams(&cfg, q); err != nil {
			return cfg, err
		}
	}
	key, err := decodeBase32Secret(secret)
	if err != nil {
		return cfg, err
	}
	cfg.secret = key
	return cfg, nil
}

// applyTOTPParams overrides the RFC defaults with the optional digits, period
// and algorithm query parameters of an otpauth URI.
func applyTOTPParams(cfg *totpConfig, q url.Values) error {
	if v := q.Get("digits"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 6 || n > 8 {
			return fmt.Errorf("unsupported digits %q", v)
		}
		cfg.digits = n
	}
	if v := q.Get("period"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n <= 0 {
			return fmt.Errorf("unsupported period %q", v)
		}
		cfg.period = n
	}
	switch strings.ToUpper(q.Get("algorithm")) {
	case "", "SHA1":
	case "SHA256":
		cfg.newH = sha256.New
	case "SHA512":
		cfg.newH = sha512.New
	default:
		return fmt.Errorf("unsupported algorithm %q", q.Get("algorithm"))
	}
	return nil
}

// decodeBase32Secret decodes a TOTP secret as users paste it: any case, with
// or without spaces, dashes and "=" padding.
func decodeBase32Secret(s string) ([]byte, error) {
	s = strings.ToUpper(strings.NewReplacer(" ", "", "-", "", "=", "").Replace(s))
	if s == "" {
		return nil, fmt.Errorf("empty OTP secret")
	}
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("OTP secret is not valid base32")
	}
	return key, nil
}

// totpCode implements RFC 6238 / RFC 4226 dynamic truncation for the time
// step containing unixTime.
func totpCode(cfg totpConfig, unixTime int64) string {
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(unixTime/cfg.period))
	mac := hmac.New(cfg.newH, cfg.secret)
	mac.Write(counter[:])
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	value := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff
	mod := uint32(1)
	for i := 0; i < cfg.digits; i++ {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", cfg.digits, value%mod)
}
