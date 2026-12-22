package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"rsc.io/qr"

	"github.com/kaka-milan-22/AnB/v3/internal/authz"
	"github.com/kaka-milan-22/AnB/v3/internal/crypto"
	"github.com/kaka-milan-22/AnB/v3/internal/keystore"
	"github.com/kaka-milan-22/AnB/v3/internal/term"
	"github.com/kaka-milan-22/AnB/v3/internal/totp"
)

const totpHelp = `Use a trusted terminal for changes. Authenticate with the Bob master password.
bob totp [--dir DIR] enable|reset|disable|status ID
bob totp list
bob totp policy show [ID]
bob totp policy validate
bob totp policy add|remove ID OP
bob totp policy default-add|default-remove OP
bob totp policy inherit ID`

func cmdTOTP(args []string) error {
	fs := newFlags("totp")
	dir := fs.String("dir", "", "Bob state directory")
	fs.Usage = func() { fmt.Fprintln(os.Stderr, totpHelp) }
	pos := parse(fs, args)
	usage := errors.New(totpHelp)
	if len(pos) == 0 {
		return usage
	}
	action := pos[0]
	pos = pos[1:]
	if action == "policy" && len(pos) > 0 {
		action += "." + pos[0]
		pos = pos[1:]
	}
	var id, op string
	write := true
	switch action {
	case "list", "policy.validate":
		if len(pos) != 0 {
			return usage
		}
		write = false
	case "policy.show":
		if len(pos) > 1 {
			return usage
		}
		if len(pos) == 1 {
			id = pos[0]
			if id == "" {
				return usage
			}
		}
		write = false
	case "status", "enable", "reset", "disable", "policy.inherit":
		if len(pos) != 1 || pos[0] == "" {
			return usage
		}
		id = pos[0]
		write = action != "status"
	case "policy.add", "policy.remove":
		if len(pos) != 2 || pos[0] == "" {
			return usage
		}
		id, op = pos[0], pos[1]
	case "policy.default-add", "policy.default-remove":
		if len(pos) != 1 {
			return usage
		}
		op = pos[0]
	default:
		return usage
	}
	d := bobDir(*dir)
	if write {
		if !term.StdinIsTTY() || !term.StdoutIsTTY() || !term.IsTTY(os.Stderr) {
			return errors.New("Bob administration requires three trusted TTYs")
		}
		if err := keystore.Harden(); err != nil {
			fmt.Fprintln(os.Stderr, "warning: memory hardening incomplete")
		}
		lock, err := lockState(d)
		if err != nil {
			return err
		}
		defer lock.Close()
	}
	az, err := authz.OpenOrDefault(filepath.Join(d, "authz.json"))
	if err != nil {
		return err
	}
	if id != "" {
		if _, ok := az.Rules[id]; !ok {
			return errors.New("identity must exist in authz.json")
		}
	}
	data, err := readFile(d, "envelope.json")
	if err != nil {
		return err
	}
	f, err := crypto.LoadEnvelopeFile(data)
	if err != nil {
		return err
	}
	p, err := totp.LoadPolicy(d, f, az)
	if err != nil {
		return err
	}
	if !write {
		if action == "policy.validate" {
			fmt.Println("TOTP policy valid")
			return nil
		}
		if action == "policy.show" && id == "" {
			return json.NewEncoder(os.Stdout).Encode(p)
		}
		var ids []string
		for name := range az.Rules {
			if id == "" || name == id {
				ids = append(ids, name)
			}
		}
		slices.Sort(ids)
		for _, name := range ids {
			_, overridden := p.Identities[name]
			fmt.Printf("%q enabled=%t override=%t required=%v\n", name, f.TOTP != nil && f.TOTP.Records[name] != "", overridden, p.Effective(name))
		}
		return nil
	}
	// Deliberately ignore ANB_BOB_PASSWORD. No administrative RPC exists.
	pass, err := term.ReadPassword("Bob master password: ")
	if err != nil {
		return err
	}
	mks, err := unwrapAll(f, pass)
	if err != nil {
		return err
	}
	s := keystore.New(nil)
	defer s.Zeroize()
	s.HoldMulti(mks, f.Current, 0)
	for _, k := range mks {
		crypto.Wipe(k)
	}
	if err := totp.Validate(s, f); err != nil {
		return err
	}
	if f.TOTP == nil {
		f.TOTP = &crypto.TOTPState{Records: map[string]string{}}
	}
	_, enabled := f.TOTP.Records[id]
	event := "TOTP_POLICY_CHANGE"
	switch action {
	case "enable", "reset":
		if enabled != (action == "reset") {
			return errors.New("use enable for new identities and reset for enrolled identities")
		}
		seed := totp.Seed()
		defer crypto.Wipe(seed)
		if err := showQR(totp.URI(id, seed)); err != nil {
			return err
		}
		code, err := term.ReadPassword("Enter 6-digit TOTP code to bind: ")
		if err != nil {
			return err
		}
		if err := totp.Enable(s, f, id, seed, code, time.Now()); err != nil {
			return err
		}
		event = "TOTP_" + strings.ToUpper(action)
	case "disable":
		if !enabled {
			return errors.New("TOTP already disabled")
		}
		delete(f.TOTP.Records, id)
		event = "TOTP_DISABLE"
	case "policy.inherit":
		if _, ok := p.Identities[id]; !ok {
			return errors.New("already inheriting default")
		}
		delete(p.Identities, id)
	default:
		if err := p.Change(id, op, strings.HasSuffix(action, "add")); err != nil {
			return err
		}
	}
	log, err := os.OpenFile(filepath.Join(d, "totp-admin.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer log.Close()
	hash, err := p.Stage(d, az)
	if err != nil {
		return err
	}
	f.TOTP.Policy = hash
	if err := totp.Save(d, s, f, true); err != nil {
		return err
	}
	line, err := json.Marshal(map[string]any{"kind": event, "ts": time.Now().UTC().Format(time.RFC3339Nano), "identity": id, "action": action, "operation": op, "uid": os.Getuid()})
	if err != nil {
		return err
	}
	if _, err := log.Write(append(line, '\n')); err != nil {
		return fmt.Errorf("state committed but audit write failed: %w", err)
	}
	if err := log.Sync(); err != nil {
		return fmt.Errorf("state committed but audit sync failed: %w", err)
	}
	fmt.Println("TOTP settings updated")
	return nil
}

func showQR(uri string) error {
	code, err := qr.Encode(uri, qr.M)
	if err != nil {
		return errors.New("cannot encode TOTP QR")
	}
	fmt.Fprintln(os.Stderr, "Private enrollment URI. Protect terminal scrollback.\n"+uri)
	// Two modules per terminal cell, with explicit light and dark colors.
	for y := -4; y < code.Size+4; y += 2 {
		var row strings.Builder
		row.WriteString("\033[30;107m")
		for x := -4; x < code.Size+4; x++ {
			n := 0
			if code.Black(x, y) {
				n++
			}
			if code.Black(x, y+1) {
				n += 2
			}
			row.WriteRune([]rune{' ', '▀', '▄', '█'}[n])
		}
		fmt.Fprintln(os.Stderr, row.String()+"\033[0m")
	}
	return nil
}
