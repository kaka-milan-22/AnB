package totp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

func Seed() []byte {
	b := make([]byte, 20)
	rand.Read(b)
	return b
}

func URI(id string, seed []byte) string {
	label := url.PathEscape(strings.ReplaceAll(id, ":", "-"))
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(seed)
	return "otpauth://totp/AnB:" + label + "?issuer=AnB&algorithm=SHA1&digits=6&period=30&secret=" + secret
}

// Code implements the six-digit SHA-1 interoperability profile of RFC 6238.
func Code(seed []byte, step int64) string {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(step))
	m := hmac.New(sha1.New, seed)
	m.Write(buf[:])
	sum := m.Sum(nil)
	n := binary.BigEndian.Uint32(sum[sum[19]&15:]) & 0x7fffffff
	return fmt.Sprintf("%06d", n%1000000)
}

func Match(seed []byte, code string, now time.Time) int64 {
	var matched int64
	step := now.Unix() / 30
	for i := step - 1; i <= step+1; i++ {
		if hmac.Equal([]byte(code), []byte(Code(seed, i))) {
			matched = i
		}
	}
	return matched
}
