package crypto

import (
	"errors"
	"strconv"
	"strings"
)

// RevisionHeader is carried inside the version prefix so normal clients
// continue to pass a single opaque packed string. It survives lazy rekey.
func RevisionHeader(revision uint64, at string) string {
	return "r" + strconv.FormatUint(revision, 10) + "@" + at + "|"
}

func SplitRevision(body string) (header, ciphertext string, err error) {
	if !strings.HasPrefix(body, "r") {
		return "", body, nil
	}
	h, raw, ok := strings.Cut(body, "|")
	if !ok || len(h) > 64 || raw == "" {
		return "", "", errors.New("invalid revision header")
	}
	return h + "|", raw, nil
}

func ValueAAD(key, header string) []byte {
	if header == "" {
		return []byte(key)
	}
	return []byte("AnB/revision/v1\x00" + key + "\x00" + header)
}
