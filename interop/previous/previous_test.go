//go:build interop

// SPDX-License-Identifier: MIT

// Package previous tests this commit against the last released version of the
// library, as originator and as target. The other tests have both sides from
// one commit, or another implementation on one side, so a change that both of
// our sides make together would pass them.
//
// It is no evidence of conformance: both sides are this library. The version
// comes from the module proxy, or from ETHERNETIP_PREVIOUS_VERSION. Nothing
// is pinned, and the test needs no container image (otfabric/engineering
// ADR-0012).
package previous

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/otfabric/go-ethernetip/interop/previous/exchange"
)

const (
	module  = "github.com/otfabric/go-ethernetip"
	timeout = 2 * time.Minute
)

// program is main of the last release: "serve" prints its address and serves
// until its input ends, "check ADDRESS" uses a target.
const program = `package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"time"

	"previous/exchange"
)

func main() {
	if len(os.Args) == 3 && os.Args[1] == "check" {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if err := exchange.Check(ctx, os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	s, err := exchange.Serve()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println(s.Addr())
	_, _ = io.Copy(io.Discard, os.Stdin)
	_ = s.Close()
}
`

func TestPreviousRelease(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	version := lastRelease(t, ctx)
	t.Logf("this commit against %s@%s", module, version)
	bin := build(t, ctx, version)

	t.Run("OriginatorToPreviousTarget", func(t *testing.T) {
		cmd := exec.CommandContext(ctx, bin, "serve")
		cmd.Stderr = os.Stderr
		in, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		out, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		addr, readErr := bufio.NewReader(out).ReadString('\n')
		if readErr == nil {
			if err := exchange.Check(ctx, strings.TrimSpace(addr)); err != nil {
				t.Errorf("this commit as originator, %s as target:\n%v", version, err)
			}
		}
		_ = in.Close()
		if err := cmd.Wait(); err != nil || readErr != nil {
			t.Errorf("the target of %s: %v, %v", version, err, readErr)
		}
	})
	t.Run("PreviousOriginatorToTarget", func(t *testing.T) {
		s, err := exchange.Serve()
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = s.Close() }()
		if b, err := exec.CommandContext(ctx, bin, "check", s.Addr().String()).CombinedOutput(); err != nil {
			t.Errorf("%s as originator, this commit as target: %v\n%s", version, err, b)
		}
	})
}

// lastRelease is the newest released version that the module proxy knows.
func lastRelease(t *testing.T, ctx context.Context) string {
	t.Helper()
	if v := os.Getenv("ETHERNETIP_PREVIOUS_VERSION"); v != "" {
		return v
	}
	released := regexp.MustCompile(`^v\d+\.\d+\.\d+$`)
	all := strings.Fields(run(t, ctx, ".", "list", "-m", "-versions", "-f", "{{range .Versions}}{{.}} {{end}}", module))
	for i := len(all) - 1; i >= 0; i-- { // in the order of their versions
		if released.MatchString(all[i]) {
			return all[i]
		}
	}
	t.Fatalf("no released version of %s in %q", module, all)
	return ""
}

// build compiles program with the exchange of this commit against version.
func build(t *testing.T, ctx context.Context, version string) string {
	t.Helper()
	dir := t.TempDir()
	src, err := os.ReadFile("exchange/exchange.go")
	if err != nil {
		t.Fatal(err)
	}
	goMod := fmt.Sprintf("module previous\n\ngo 1.26\n\nrequire %s %s\n", module, version)
	for name, b := range map[string][]byte{"go.mod": []byte(goMod), "main.go": []byte(program), "exchange/exchange.go": src} {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	bin := filepath.Join(dir, "previous")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	run(t, ctx, dir, "mod", "tidy")
	run(t, ctx, dir, "build", "-o", bin, ".")
	if got := strings.Fields(run(t, ctx, dir, "list", "-m", module)); len(got) != 2 || got[1] != version {
		t.Fatalf("built with %q, want %s", got, version)
	}
	return bin
}

func run(t *testing.T, ctx context.Context, dir string, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(ctx, "go", args...)
	cmd.Dir, cmd.Env = dir, append(os.Environ(), "GOWORK=off", "GOFLAGS=-mod=mod")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	b, err := cmd.Output()
	if err != nil {
		t.Fatalf("go %s: %v\n%s", strings.Join(args, " "), err, stderr.String())
	}
	return string(b)
}
