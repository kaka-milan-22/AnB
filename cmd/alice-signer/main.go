// alice-signer owns both keys, the complete TLS connection and all delivery.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"runtime/debug"
	"time"
	"unicode"

	"github.com/kaka-milan-22/AnB/v5/internal/access"
	"github.com/kaka-milan-22/AnB/v5/internal/approval"
	"github.com/kaka-milan-22/AnB/v5/internal/hardware"
	ipc "github.com/kaka-milan-22/AnB/v5/internal/signeripc"
	"golang.org/x/sys/unix"
)

const signerVersion = "1.1.0"

var (
	errNoProfile = errors.New("profile not found")
	errProfile   = errors.New("invalid profile")
	errKeychain  = errors.New("device unavailable")
	errDelivery  = errors.New("delivery failed")
)

func init() { runtime.LockOSThread() }
func safeField(s string) bool {
	if len(s) == 0 || len(s) > 255 {
		return false
	}
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

func main() {
	debug.SetTraceback("none")
	os.Clearenv()
	if len(os.Args) == 2 && os.Args[1] == "version" {
		fmt.Printf("alice-signer %s IPC %d wire %d\n", signerVersion, ipc.Version, access.Version)
		return
	}
	// A verified recovery kit probes the new Mac before changing it. This
	// entry point cannot create keys, open a profile or authorize a request.
	if len(os.Args) == 3 && os.Args[1] == "check-approval" {
		if err := hardware.Native().CheckApproval(approval.Mode(os.Args[2])); err != nil {
			fmt.Fprintln(os.Stderr, "alice-signer:", err)
			os.Exit(1)
		}
		return
	}
	self, e := os.Executable()
	if e != nil || self != ipc.Path || !hardware.CryptoKitEnabled || !secureProcess() || ipc.CheckInstall() != nil {
		os.Exit(2)
	}
	if len(os.Args) > 2 && os.Args[1] == "enroll" {
		if err := enroll(os.Args[2], os.Args[3:]); err != nil {
			code := errorCode(err)
			switch {
			case errors.Is(err, approval.ErrMode):
				fmt.Fprintln(os.Stderr, "alice-signer:", approval.ErrMode)
			case code != "refused":
				fmt.Fprintln(os.Stderr, "alice-signer:", (ipc.Request{}).Error(code))
			default:
				fmt.Fprintln(os.Stderr, "alice-signer: enrollment cancelled or failed")
			}
			os.Exit(1)
		}
		return
	}
	if len(os.Args) != 2 || os.Args[1] != "ipc" {
		os.Exit(2)
	}
	var pipes [3]*os.File
	for i := range pipes {
		fd := 3 + i
		unix.CloseOnExec(fd)
		f := os.NewFile(uintptr(fd), "ipc")
		st, e := f.Stat()
		if e != nil || st.Mode()&os.ModeNamedPipe == 0 {
			os.Exit(2)
		}
		pipes[i] = f
	}
	if serve(pipes) != nil {
		os.Exit(1)
	}
}

func serve(pipes [3]*os.File) error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stop := func() {
		cancel()
		time.Sleep(100 * time.Millisecond)
		os.Exit(1)
	}
	go func() {
		var one [1]byte
		pipes[2].Read(one[:])
		stop()
	}()
	timer := time.AfterFunc(10*time.Second, stop)
	defer timer.Stop()
	var q ipc.Request
	reply := ipc.Response{Version: ipc.Version, Signer: signerVersion}
	err := ipc.Read(pipes[0], &q, ipc.MaxRequest)
	pipes[0].Close()
	if err == nil {
		timer.Reset(190 * time.Second)
		err = handle(ctx, q, &reply)
	}
	if err != nil {
		reply.Result = nil
		reply.Error = errorCode(err)
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	timer.Reset(5 * time.Second)
	return ipc.Write(pipes[1], reply, ipc.MaxResponse)
}

func errorCode(e error) string {
	for _, pair := range []struct {
		err  error
		code string
	}{
		{ipc.Invalid, "invalid"}, {ipc.Upgrade, "upgrade"}, {errTerminal, "terminal"}, {errNoProfile, "profile-missing"}, {errProfile, "profile"}, {errKeychain, "keychain"}, {errDelivery, "delivery"},
		{access.ErrUnknown, "unknown"}, {access.ErrKeyNotFound, "missing"}, {access.ErrKeyExists, "exists"}, {access.ErrExecutor, "executor"},
		{access.ErrRateLimited, "rate"}, {access.ErrApprovalDenied, "approval-denied"}, {access.ErrPolicy, "policy"}, {access.ErrExpired, "expired"}, {access.ErrUnavailable, "unavailable"}, {access.ErrVault, "vault"}, {access.ErrLocked, "locked"},
		{access.ErrExecutorRefused, "executor refused"}, {access.ErrExecutorUnavailable, "executor unavailable"},
		{access.ErrCapacity, "capacity"}, {access.ErrInvalidOperation, "v4 required or invalid operation"},
		{hardware.ErrCancelled, "cancel"}, {hardware.ErrTouchCancelled, "touch-cancel"}, {hardware.ErrTouchUnavailable, "touch-unavailable"}, {hardware.ErrTouchRejected, "touch-failed"}, {hardware.ErrTouchFailed, "touch"},
		{hardware.ErrPasswordUnavailable, "password-unavailable"}, {hardware.ErrPasswordFailed, "password-failed"}, {hardware.ErrNoEnclave, "enclave-unavailable"},
	} {
		if errors.Is(e, pair.err) {
			return pair.code
		}
	}
	return "refused"
}

func handle(ctx context.Context, q ipc.Request, reply *ipc.Response) error {
	r, e := q.Business()
	if e != nil {
		return e
	}
	if q.Operation == "doctor" || q.Operation == "doctor-approval" {
		reply.Enclave = hardware.EnclaveAvailable()
	}
	call := func(check func() error) (access.Response, error) {
		p, cfg, device, e := config(q.Profile)
		if q.Operation == "doctor-approval" && (e == nil || errors.Is(e, errKeychain)) {
			// A trusted profile can still report its mode when its keys are locked.
			reply.Mode = p.Mode.Stored()
			reply.ApprovalAvailable = e == nil && hardware.Native().CheckApproval(reply.Mode) == nil
		}
		if e != nil {
			return access.Response{}, e
		}
		reply.Keychain = true
		if e = check(); e != nil {
			return access.Response{}, e
		}
		out, e := access.Call(p.Address, cfg, r, checkedApproval{device, check})
		if e != nil {
			return access.Response{}, e
		}
		if out.Identity != p.Identity || out.Role != access.Role {
			clear(out.RevealBytes)
			return access.Response{}, errProfile
		}
		return out, nil
	}
	rule, _ := access.Classify(r.Op)
	if !rule.ExposesPlaintext {
		out, e := call(ctx.Err)
		if e != nil {
			return e
		}
		reply.Result = ipc.Public(out)
		return nil
	}
	if r.Op == "reveal" {
		e = withTerminalContext(ctx, func(check func() error) (access.Response, error) {
			return call(check)
		})
	} else {
		e = boundTerminal(func(check func() error, dst *os.File) error { return deliver(ctx, r, check, dst, call) })
	}
	if e == nil {
		reply.Result = &ipc.Result{Version: access.Version, Status: "ok"}
	}
	return e
}
