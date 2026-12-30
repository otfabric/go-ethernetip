// SPDX-License-Identifier: MIT

// Command genproject generates logixproject/internal/sampleproject/project_gen.go
// from logixproject/testdata/sample_project.L5X with logixproject.GenerateGo:
// the generator's output, committed, compiled and tested like any package. With -check it
// fails when the committed file differs from what the generator writes.
package main

import (
	"bytes"
	"flag"
	"fmt"
	"os"

	"github.com/otfabric/go-ethernetip/l5x"
	"github.com/otfabric/go-ethernetip/logixproject"
)

const (
	source = "logixproject/testdata/sample_project.L5X"
	target = "logixproject/internal/sampleproject/project_gen.go"
)

func main() {
	check := flag.Bool("check", false, "fail when the generated file is out of date instead of writing it")
	flag.Parse()
	if err := run(*check); err != nil {
		fmt.Fprintln(os.Stderr, "genproject:", err)
		os.Exit(1)
	}
}

func run(check bool) error {
	// The files are read and written under the working directory, the
	// repository root, and nowhere else.
	root, err := os.OpenRoot(".")
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	b, err := root.ReadFile(source)
	if err != nil {
		return err
	}
	p, err := l5x.Parse(bytes.NewReader(b))
	if err != nil {
		return err
	}
	src, err := logixproject.GenerateGo(p, logixproject.GenerateOptions{Package: "sampleproject", Source: source, License: "MIT"})
	if err != nil {
		return err
	}
	if check {
		have, err := root.ReadFile(target)
		if err != nil || !bytes.Equal(have, src) {
			return fmt.Errorf("out of date, run make generate: %s", target)
		}
		return nil
	}
	return root.WriteFile(target, src, 0o600)
}
