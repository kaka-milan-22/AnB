package term

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"unicode/utf8"

	"golang.org/x/sys/unix"
	xterm "golang.org/x/term"
)

func BobPassword() (string, error) {
	return bobPrompt(os.Stdin, os.Stderr, "Bob master password: ")
}

func NewBobPassword() (string, error) {
	return newBobPassword(os.Stdin, os.Stderr)
}

func newBobPassword(in *os.File, out io.Writer) (string, error) {
	first, err := bobPrompt(in, out, "New Bob master password: ")
	if err != nil {
		return "", err
	}
	if first == "" {
		return "", errors.New("empty value")
	}
	second, err := bobPrompt(in, out, "Confirm Bob master password: ")
	if err != nil {
		return "", err
	}
	if first != second {
		return "", errors.New("entries did not match")
	}
	return first, nil
}

// Disable echo before showing the prompt. Read Ctrl-C as input so even PID 1
// in a Docker PTY can unwind normally. Poll for externally delivered signals
// without leaving a blocked reader that could consume the next confirmation.
func bobPrompt(in *os.File, out io.Writer, prompt string) (password string, err error) {
	fd := int(in.Fd())
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(stop)
	state, err := xterm.MakeRaw(fd)
	if err != nil {
		return "", err
	}
	defer func() {
		if restoreErr := xterm.Restore(fd, state); restoreErr != nil {
			password = ""
			err = restoreErr
		}
		fmt.Fprintln(out)
	}()
	if _, err = io.WriteString(out, prompt); err != nil {
		return "", err
	}
	var buf []byte
	defer func() { clear(buf) }()
	poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	cancelled := errors.New("password entry cancelled")
	for {
		select {
		case <-stop:
			return "", cancelled
		default:
		}
		n, e := unix.Poll(poll, 100)
		if e == unix.EINTR {
			continue
		}
		if e != nil {
			return "", e
		}
		if n == 0 {
			continue
		}
		var b [1]byte
		n, e = unix.Read(fd, b[:])
		if e == unix.EINTR {
			continue
		}
		if e != nil {
			return "", e
		}
		if n == 0 {
			return "", io.EOF
		}
		switch b[0] {
		case '\r', '\n':
			return string(buf), nil
		case 3:
			return "", cancelled
		case 4:
			return "", io.EOF
		case 21:
			clear(buf)
			buf = buf[:0]
		case 8, 127:
			_, size := utf8.DecodeLastRune(buf)
			clear(buf[len(buf)-size:])
			buf = buf[:len(buf)-size]
		default:
			buf = append(buf, b[0])
		}
	}
}
