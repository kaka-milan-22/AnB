//go:build !anb_v3_test

package main

import (
	"testing"

	"github.com/kaka-milan-22/AnB/v5/internal/access"
)

func TestRevealArguments(t *testing.T) {
	for _, args := range [][]string{{"--reveal", "dev.example"}, {"dev.example", "--reveal"}, {"dev.example"}} {
		r, e := operation("get", args)
		if e != nil || r.Key != "dev.example" || (len(args) == 2 && (r.Op != "reveal" || r.Target != access.TerminalTarget)) || (len(args) == 1 && (r.Op != "metadata" || r.Target != "")) {
			t.Fatal("wrong destination")
		}
	}
}

func TestOnlyExecutorID(t *testing.T) {
	r, e := operation("exec", []string{"--operation", "github-api"})
	if e != nil || r.Executor != "github-api" || r.Op != "exec" || r.Version != access.Version {
		t.Fatal(e)
	}
	for _, args := range [][]string{{"--operation", "github-api", "--", "sh"}, {"--env", "K=v"}, {"--", "/bin/sh"}} {
		if _, e = operation("exec", args); e == nil {
			t.Fatal("accepted dynamic inputs")
		}
	}
	if _, e = operation("approve", []string{"old"}); e == nil {
		t.Fatal("ticket accepted")
	}
}
