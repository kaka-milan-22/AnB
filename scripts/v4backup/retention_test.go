package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Route the configured gdrive: name to a private local alias, with no inherited
// rclone settings or access to the operator's config file.
func TestRetention(t *testing.T) {
	if os.Getenv("ANB_TEST_V4_CLI") != "1" {
		t.Skip("set ANB_TEST_V4_CLI=1")
	}
	root := t.TempDir()
	cli, e := filepath.Abs("../anb-vault-v4.sh")
	must(t, e)
	rclone, e := exec.LookPath("rclone")
	must(t, e)
	src := filepath.Join(root, "fixture")
	must(t, install(fixture(t)["bob"], src, false))
	id := filepath.Join(root, "identity")
	must(t, exec.Command("age-keygen", "-o", id).Run())
	recipient, e := exec.Command("age-keygen", "-y", id).Output()
	must(t, e)
	must(t, os.WriteFile(filepath.Join(root, "rclone"), []byte(`#!/bin/sh
set -eu
echo "$*" >> "$HOME/actions"
if [ "$1" = "${FAIL_RCLONE:-}" ]; then exit 41; fi
if [ "$1" = lsf ] && [ "${FAIL_RCLONE:-}" = stale ]; then exit 0; fi
exec /usr/bin/env -i HOME="$HOME" PATH=/usr/bin:/bin RCLONE_CONFIG_GDRIVE_TYPE=alias RCLONE_CONFIG_GDRIVE_REMOTE="$HOME/cloud" "$REAL_RCLONE" --config /dev/null "$@"
`), 0700))
	// Preserve the build cache even when HOME is isolated.
	cache, e := exec.Command("go", "env", "GOCACHE").Output()
	must(t, e)
	mod, e := exec.Command("go", "env", "GOMODCACHE").Output()
	must(t, e)
	local := filepath.Join(root, "local")
	remote := filepath.Join(root, "cloud", "archives")
	for _, d := range []string{local, remote} {
		must(t, os.MkdirAll(d, 0700))
	}
	name := func(i int) string { return fmt.Sprintf("anb-401-bob-202001%02dT000000Z-abcdef012345.tar.age", i) }
	protected := []string{"anb-alice-20200101T000000Z.age", "anb-401-bob-prerestore-20200101T000000Z-abcdef012345.tar.age", "anb-401-human-20200101T000000Z-abcdef012345.tar.age", "unrelated.age"}
	for _, d := range []string{local, remote} {
		for i := 1; i <= 12; i++ {
			must(t, os.WriteFile(filepath.Join(d, name(i)), []byte("old"), 0600))
		}
		for _, f := range protected {
			must(t, os.WriteFile(filepath.Join(d, f), []byte("keep"), 0600))
		}
	}
	run := func(ok bool, fail string, args ...string) {
		t.Helper()
		c := exec.Command(cli, append([]string{"backup", "bob", "--dir", src, "-o", local}, args...)...)
		c.Env = []string{"HOME=" + root, "PATH=" + root + ":" + os.Getenv("PATH"), "GOCACHE=" + strings.TrimSpace(string(cache)), "GOMODCACHE=" + strings.TrimSpace(string(mod)), "ANB_BACKUP_REMOTE=gdrive:archives", "REAL_RCLONE=" + rclone, "ANB_AGE_RECIPIENT=" + strings.TrimSpace(string(recipient)), "FAIL_RCLONE=" + fail}
		out, e := c.CombinedOutput()
		if (e == nil) != ok {
			t.Fatalf("%v %s %v %s", args, fail, e, out)
		}
	}
	count := func(d string, n int) {
		t.Helper()
		found, e := filepath.Glob(filepath.Join(d, "anb-401-bob-[0-9]*.tar.age"))
		must(t, e)
		if len(found) != n {
			t.Fatalf("%s got %d want %d", d, len(found), n)
		}
		for _, f := range protected {
			_, e = os.Stat(filepath.Join(d, f))
			must(t, e)
		}
	}
	run(false, "", "-k", "-1")
	run(false, "copyto")
	count(local, 13)
	count(remote, 12)
	run(false, "lsf")
	count(local, 14)
	count(remote, 13)
	run(false, "stale")
	count(local, 15)
	count(remote, 14)
	run(false, "deletefile")
	count(local, 16)
	count(remote, 15)
	run(true, "")
	count(local, 10)
	count(remote, 10)
	for _, d := range []string{local, remote} {
		if _, e = os.Stat(filepath.Join(d, name(1))); !os.IsNotExist(e) {
			t.Fatal("oldest retained")
		}
		_, e = os.Stat(filepath.Join(d, name(12)))
		must(t, e)
	}
	actions := func() []byte { b, e := os.ReadFile(filepath.Join(root, "actions")); must(t, e); return b }
	before := actions()
	for _, part := range []string{"copyto --checksum --immutable --", "lsf --files-only --max-depth 1 -- gdrive:archives", "deletefile --drive-use-trash=true -- gdrive:archives/"} {
		if !bytes.Contains(before, []byte(part)) {
			t.Fatal(part)
		}
	}
	run(true, "", "--no-upload", "-k", "1")
	count(local, 1)
	count(remote, 10)
	if !bytes.Equal(actions(), before) {
		t.Fatal("unexpected rclone call")
	}
	run(true, "", "-k", "0")
	count(local, 2)
	count(remote, 11)
	run(true, "", "--upload", "gdrive:other/", "-k", "1")
	count(local, 1)
	count(remote, 11)
	copies, e := filepath.Glob(filepath.Join(root, "cloud/other/*.age"))
	must(t, e)
	if len(copies) != 1 {
		t.Fatal("wrong custom destination")
	}
	must(t, exec.Command(cli, "verify", "bob", copies[0], "-i", id).Run())
}
