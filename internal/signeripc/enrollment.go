package signeripc

import (
	"errors"
	"flag"
	"io"

	"github.com/kaka-milan-22/AnB/v5/internal/access"
	"github.com/kaka-milan-22/AnB/v5/internal/approval"
)

// Enrollment is parsed independently by both executables. It is never an
// IPC request. In particular the CLI cannot select a mode for an operation.
type Enrollment struct {
	Name, Label, Address, Server, CA string
	Mode                             approval.Mode
}

func ParseEnrollment(args []string) (Enrollment, error) {
	var opts Enrollment
	fs := flag.NewFlagSet("identity enroll", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&opts.Name, "name", "operator", "certificate CN")
	fs.StringVar(&opts.Label, "label", "", "new hardware key label")
	fs.StringVar(&opts.Address, "bob", "", "host:port")
	fs.StringVar(&opts.Server, "server-name", "localhost", "Bob SAN")
	fs.StringVar(&opts.CA, "ca", "", "trusted CA certificate")
	var modeErr error
	fs.Func("approval-mode", "touch-id or device-password", func(value string) error {
		if opts.Mode != "" || !approval.Mode(value).Valid() {
			modeErr = approval.ErrMode
			return modeErr
		}
		opts.Mode = approval.Mode(value)
		return nil
	})
	if err := fs.Parse(args); err != nil {
		if modeErr != nil || (len(args) > 0 && (args[len(args)-1] == "--approval-mode" || args[len(args)-1] == "-approval-mode")) {
			return Enrollment{}, approval.ErrMode
		}
		return Enrollment{}, Invalid
	}
	if opts.Label == "" {
		opts.Label = opts.Name
	}
	if fs.NArg() != 0 || !access.Name(opts.Name) || !access.Name(opts.Label) || opts.Address == "" || opts.Server == "" || opts.CA == "" {
		return Enrollment{}, errors.New("invalid enrollment arguments (see alice identity enroll --help)")
	}
	if opts.Mode == "" {
		opts.Mode = approval.TouchID
	}
	return opts, nil
}
