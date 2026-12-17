package term

import (
	"errors"
	"io"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/creack/pty"
	xterm "golang.org/x/term"
)

func TestBobTTY(t *testing.T) {
	for _, tc := range []struct {
		name, input string
		newPW, ok   bool
	}{
		{"current", "fixture\r", false, true}, {"new", "fixture\r", true, true},
		{"interrupt", "fixture\x03", false, false}, {"EOF", "fixture\x04", false, false},
		{"mismatch", "fixture\r", true, false}, {"signal", "", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, s, e := pty.Open()
			if e != nil {
				t.Fatal(e)
			}
			defer m.Close()
			defer s.Close()
			fd := int(s.Fd())
			orig, e := xterm.GetState(fd)
			if e != nil {
				t.Fatal(e)
			}
			prevIn, prevErr := os.Stdin, os.Stderr
			os.Stdin, os.Stderr = s, s
			defer func() { os.Stdin, os.Stderr = prevIn, prevErr }()
			done := make(chan bool, 1)
			go func() {
				fn := BobPassword
				if tc.newPW {
					fn = NewBobPassword
				}
				got, err := fn()
				done <- ((tc.ok && err == nil && got == "fixture") || (!tc.ok && err != nil && got == ""))
			}()
			expect := func(text string) {
				t.Helper()
				r := make(chan bool, 1)
				go func() {
					b := make([]byte, len(text))
					_, err := io.ReadFull(m, b)
					r <- err == nil && string(b) == text
				}()
				select {
				case ok := <-r:
					if !ok {
						t.Fatal("wrong prompt, echo or newline")
					}
				case <-time.After(3 * time.Second):
					t.Fatal("TTY timeout")
				}
			}
			if tc.newPW {
				expect("New Bob master password: ")
			} else {
				expect("Bob master password: ")
			}
			if tc.name == "signal" {
				p, _ := os.FindProcess(os.Getpid())
				if e = p.Signal(os.Interrupt); e != nil {
					t.Fatal(e)
				}
			} else {
				if _, e = m.WriteString(tc.input); e != nil {
					t.Fatal(e)
				}
			}
			expect("\r\n")
			if tc.newPW {
				expect("Confirm Bob master password: ")
				if tc.ok {
					m.WriteString(tc.input)
				} else {
					m.WriteString("different\r")
				}
				expect("\r\n")
			}
			select {
			case good := <-done:
				if !good {
					t.Fatal("bad result")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("stuck")
			}
			restored, e := xterm.GetState(fd)
			if e != nil || !reflect.DeepEqual(orig, restored) {
				t.Fatal("TTY not restored")
			}
		})
	}
}

type failingPrompt struct{}

func (failingPrompt) Write([]byte) (int, error) { return 0, errors.New("output unavailable") }
func TestPromptWriteFailure(t *testing.T) {
	m, s, e := pty.Open()
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	defer s.Close()
	fd := int(s.Fd())
	before, _ := xterm.GetState(fd)
	if _, e = bobPrompt(s, failingPrompt{}, "test"); e == nil {
		t.Fatal("expected error")
	}
	after, _ := xterm.GetState(fd)
	if !reflect.DeepEqual(before, after) {
		t.Fatal("TTY not restored")
	}
}
