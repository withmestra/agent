// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"withmestra.com/agent/update/layout"
)

// runAdoptPackage is what the package's install script runs, from the packaged copy of the agent: it points
// the current link at that copy unless the machine already runs a newer version (see layout.AdoptPackaged).
func runAdoptPackage(args []string, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		fmt.Fprintln(stderr, "usage: mestra-agent adopt-package")
		return 2
	}
	exe, err := os.Executable()
	if err == nil {
		exe, err = filepath.EvalSymlinks(exe)
	}
	if err != nil {
		fmt.Fprintf(stderr, "mestra-agent: %v\n", err)
		return 1
	}
	// <root>/versions/<version>/mestra-agent
	vdir := filepath.Dir(exe)
	if filepath.Base(exe) != layout.BinaryName || filepath.Base(filepath.Dir(vdir)) != layout.VersionsDir {
		fmt.Fprintf(stderr, "mestra-agent: %s is not in a versions/<version>/ directory\n", exe)
		return 1
	}
	root, v := filepath.Dir(filepath.Dir(vdir)), filepath.Base(vdir)
	moved, err := layout.Layout{Root: root}.AdoptPackaged(v)
	if err != nil {
		fmt.Fprintf(stderr, "mestra-agent: %v\n", err)
		return 1
	}
	if moved {
		fmt.Fprintf(stdout, "Now running version %s.\n", v)
	} else {
		fmt.Fprintf(stdout, "Keeping the installed version; it is not older than %s.\n", v)
	}
	return 0
}
