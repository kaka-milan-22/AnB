package signeripc

import (
	"context"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

func command(ctx context.Context, path string, args ...string) *exec.Cmd {
	c := exec.CommandContext(ctx, path, args...)
	c.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C", "GOTRACEBACK=none"}
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
	return c
}

// Enrollment is a separate, interactive staging operation. No enroll fields
// are recognized by the normal business protocol.
func Enroll(profile string, args []string) error {
	if e := CheckInstall(); e != nil {
		return e
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	if command(ctx, Path, append([]string{"enroll", profile}, args...)...).Run() != nil {
		return Lost
	}
	return nil
}

func Call(q Request) (Response, error) {
	if e := CheckInstall(); e != nil {
		return Response{}, e
	}
	return exchange(Path, q, 210*time.Second)
}

func exchange(path string, q Request, timeout time.Duration) (Response, error) {
	var result Response
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	// fd 3 receives a request, fd 4 returns a public result. EOF on fd 5
	// cancels processing even after fd 3 was closed to delimit the frame.
	var pipes [3][2]*os.File
	for i := range pipes {
		r, w, e := os.Pipe()
		if e != nil {
			return result, Lost
		}
		defer r.Close()
		defer w.Close()
		pipes[i] = [2]*os.File{r, w}
	}
	cmd := command(ctx, path, "ipc")
	cmd.ExtraFiles = []*os.File{pipes[0][0], pipes[1][1], pipes[2][0]}
	if cmd.Start() != nil {
		return result, Lost
	}
	for _, f := range cmd.ExtraFiles {
		f.Close()
	}
	e := Write(pipes[0][1], q, MaxRequest)
	pipes[0][1].Close()
	if e != nil {
		cancel()
		cmd.Wait()
		if e == Lost {
			return result, Failure(q.Operation)
		}
		return result, e
	}
	readErr := Read(pipes[1][0], &result, MaxResponse)
	pipes[1][0].Close()
	if cmd.Wait() != nil || readErr != nil {
		return Response{}, Failure(q.Operation)
	}
	if result.Version != Version {
		return Response{}, Upgrade
	}
	if result.Signer == "" || (result.Error == "") != (result.Result != nil) {
		return Response{}, Failure(q.Operation)
	}
	return result, q.Error(result.Error)
}

// CheckCompatibility is intentionally offline and never loads a Profile.
func CheckCompatibility() error {
	if e := CheckInstall(); e != nil {
		return e
	}
	b, e := system(Path, "version")
	if e != nil {
		return Lost
	}
	return checkVersion(string(b))
}

func checkVersion(version string) error {
	fields := strings.Fields(version)
	if len(fields) != 6 || fields[0] != "alice-signer" || fields[2] != "IPC" || fields[3] != strconv.Itoa(Version) || fields[4] != "wire" || fields[5] != "401" {
		return Upgrade
	}
	// These IPC 1 signers reject extended keys before contacting Bob.
	if fields[1] == "1.0.0" || fields[1] == "1.0.1" {
		return Upgrade
	}
	return nil
}
