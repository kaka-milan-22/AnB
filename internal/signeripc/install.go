package signeripc

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/kaka-milan-22/AnB/v5/internal/approval"
)

const Base = "/Library/AnB"
const Path = Base + "/bin/alice-signer"
const Pin = Base + "/alice-signer.sha256"

var Untrusted = errors.New("alice-signer missing or untrusted; check administrator installation")

const owner = 0

// Check every component before opening a profile, binary or pin. The
// permission bits alone cannot exclude an additional macOS write ACL.
func Protected(paths ...string) error {
	return protected(false, paths...)
}

func ProtectedDir(path string) error { return protected(true, path) }

func protected(directory bool, paths ...string) error {
	seen := map[string]bool{}
	args := []string{"-lde"}
	for _, path := range paths {
		if !strings.HasPrefix(path, Base+"/") || filepath.Clean(path) != path {
			return Untrusted
		}
		for p := path; !seen[p]; p = filepath.Dir(p) {
			st, e := os.Lstat(p)
			if e != nil || st.Sys().(*syscall.Stat_t).Uid != owner || st.Mode().Perm()&0022 != 0 || st.Mode()&os.ModeSymlink != 0 || (p == path && !directory && !st.Mode().IsRegular()) || ((directory || p != path) && !st.IsDir()) {
				return Untrusted
			}
			if p == Path && (st.Mode().Perm() != 0755 || st.Sys().(*syscall.Stat_t).Gid != 0 || st.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0) {
				return Untrusted
			}
			args = append(args, p)
			seen[p] = true
		}
	}
	data, e := system("/bin/ls", args...)
	if e != nil || bytes.Count(data, []byte{'\n'}) != len(seen) {
		return Untrusted
	}
	return nil
}

func system(path string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/bin"}
	return cmd.CombinedOutput()
}

func CheckInstall() error {
	if err := approval.PlatformError(); err != nil {
		return err
	}
	if Protected(Path, Pin) != nil {
		return Untrusted
	}
	b, e := os.ReadFile(Pin)
	if e != nil || len(b) != 65 || b[64] != '\n' {
		return Untrusted
	}
	f, e := os.Open(Path)
	if e != nil {
		return Untrusted
	}
	defer f.Close()
	hash := sha256.New()
	if _, e = io.Copy(hash, f); e != nil || hex.EncodeToString(hash.Sum(nil)) != string(b[:64]) {
		return Untrusted
	}
	return signature(Path)
}

func signature(path string) error {
	if _, e := system("/usr/bin/codesign", "--verify", "--strict", "-R=identifier \"org.anb.alice.signer\"", path); e != nil {
		return Untrusted
	}
	info, e := system("/usr/bin/codesign", "-d", "--verbose=3", path)
	if e != nil || !bytes.Contains(info, []byte(" flags=0x10002(adhoc,runtime) ")) {
		return Untrusted
	}
	ent, e := system("/usr/bin/codesign", "-d", "--entitlements", "-", "--xml", path)
	if e != nil || bytes.Contains(ent, []byte("<key>")) {
		return Untrusted
	}
	return nil
}
