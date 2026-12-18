//go:build darwin && arm64 && cgo && anb_cryptokit

// Interactive integration check. No installed identities, network destinations,
// installed profiles or operator state are accepted as inputs.
package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"os"
	"runtime"
	"time"

	"github.com/kaka-milan-22/AnB/v5/internal/access"
	"github.com/kaka-milan-22/AnB/v5/internal/approval"
	"github.com/kaka-milan-22/AnB/v5/internal/ca"
	"github.com/kaka-milan-22/AnB/v5/internal/crypto"
	"github.com/kaka-milan-22/AnB/v5/internal/hardware"
	"github.com/kaka-milan-22/AnB/v5/internal/keystore"
	"github.com/kaka-milan-22/AnB/v5/internal/localvault"
	"github.com/kaka-milan-22/AnB/v5/internal/mtls"
	"github.com/kaka-milan-22/AnB/v5/internal/server"
)

func init() { runtime.LockOSThread() }
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "FAIL:", err)
		os.Exit(1)
	}
}

func run() error {
	extended := flag.Bool("ux", false, "include sensitive operations")
	mode := flag.String("approval-mode", string(approval.TouchID), "touch-id or device-password")
	flag.Parse()
	if flag.NArg() != 0 || !approval.Mode(*mode).Valid() {
		return errors.New("usage: cryptokit-smoke [--ux] [--approval-mode touch-id|device-password]")
	}
	const name = "anb-local-test"
	const target = "dev.cryptokit-test"
	dir, err := os.MkdirTemp("", "anb-cryptokit-smoke-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	authority, err := ca.NewCA("temporary-ca", time.Hour)
	if err != nil {
		return err
	}
	fmt.Println("Isolated test: two ephemeral hardware keys, CSR, mTLS and one synthetic create.")
	device, pair, err := hardware.CreateCryptoKitMode(name, approval.Mode(*mode))
	if err != nil {
		return err
	}
	defer clear(pair)
	spki, err := x509.MarshalPKIXPublicKey(device.TLS().Public())
	if err != nil {
		return err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: name}}, device.TLS())
	if err != nil {
		return fmt.Errorf("CSR: %w", err)
	}
	cert, err := authority.SignOperator(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr}), sha256.Sum256(spki), time.Hour)
	if err != nil {
		return err
	}
	fmt.Println("PASS hardware CSR and ML-DSA-65 issuer")
	block, _ := pem.Decode(cert)
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return err
	}
	approvalPoint, err := device.ApprovalPublic()
	if err != nil {
		return err
	}
	restored, err := hardware.RestoreCryptoKit(pair)
	if err != nil {
		return err
	}
	client, err := mtls.SignerClient(leaf, restored.TLS(), authority.CertPEM, "localhost")
	if err != nil {
		return err
	}
	policy, err := json.Marshal(access.Policy{Version: access.Version, Revision: 1, Default: "deny", TTL: 90, Identities: map[string]access.Identity{
		name: {Role: access.Role, Rate: 12, Fingerprint: access.Digest(leaf.Raw), SPKI: access.Digest(spki), Approval: hex.EncodeToString(approvalPoint)},
	}, Executors: map[string]access.Executor{}, Revoked: []string{}})
	if err != nil {
		return err
	}
	if err = access.Apply(dir, policy); err != nil {
		return err
	}
	master, err := crypto.NewMasterKey()
	if err != nil {
		return err
	}
	keys := keystore.New(nil)
	defer keys.Zeroize()
	keys.Hold(master, 0)
	crypto.Wipe(master)
	v := localvault.Open(dir)
	data, err := v.Load()
	if err != nil {
		return err
	}
	if err = v.Save(data); err != nil {
		return err
	}
	audit := func(string, ...any) {}
	service, err := access.New(dir, keys, audit)
	if err != nil {
		return err
	}
	sc, sk, err := authority.IssueServer([]string{"localhost"}, time.Hour)
	if err != nil {
		return err
	}
	cfg, err := mtls.ServerConfig(sc, sk, authority.CertPEM)
	if err != nil {
		return err
	}
	cfg.SessionTicketsDisabled = true
	cfg.VerifyConnection = service.VerifyConnection
	l, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		return err
	}
	done := make(chan struct{})
	go func() { defer close(done); server.Sessions(service.Session, audit).Serve(l) }()
	defer func() { l.Close(); <-done }()
	fmt.Println("Restored. Expect silent mTLS and create", target)
	result, err := access.Call(l.Addr().String(), client, access.Request{Version: access.Version, Op: "create", Key: target, Value: "test-only"}, nil)
	if err != nil {
		data, checkErr := v.Load()
		if checkErr != nil {
			return checkErr
		}
		if _, ok := data.Get(target); ok {
			return errors.New("unexpected commit after error")
		}
		fmt.Println("Verified synthetic key absent after failed create")
		return err
	}
	after, err := v.Load()
	if err != nil {
		return err
	}
	if _, ok := after.Get(target); !ok || result.Status != "ok" || result.Identity != name || result.Role != access.Role {
		return errors.New("unexpected result")
	}
	fmt.Println("PASS TLS 1.3 mTLS and synthetic insert without approval")
	if *extended {
		for _, r := range []access.Request{
			{Version: access.Version, Op: "status"}, {Version: access.Version, Op: "list"}, {Version: access.Version, Op: "has", Key: target}, {Version: access.Version, Op: "audit"}, {Version: access.Version, Op: "metadata", Key: target},
			{Version: access.Version, Op: "overwrite", Key: target, Value: "replacement-fixture"},
			{Version: access.Version, Op: "reveal", Key: target, Target: access.TerminalTarget}, {Version: access.Version, Op: "delete", Key: target},
		} {
			fmt.Println("Next synthetic operation", r.Op)
			out, e := access.Call(l.Addr().String(), client, r, restored)
			if e != nil {
				return e
			}
			badReveal := r.Op == "reveal" && !bytes.Equal(out.RevealBytes, []byte("replacement-fixture"))
			clear(out.RevealBytes)
			if out.Status != "ok" || out.Identity != name || out.Role != access.Role || badReveal {
				return errors.New("unexpected test result")
			}
		}
		after, err := v.Load()
		if err != nil {
			return err
		}
		if _, ok := after.Get(target); ok {
			return errors.New("synthetic delete missing")
		}
		fmt.Println("PASS queries, overwrite, reveal (value not printed), delete")
	}
	return nil
}
