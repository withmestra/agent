// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"withmestra.com/agent/client"
)

const defaultEnvFile = "/etc/mestra-agent/agent.env"

// commandRunner runs a program and returns its error; tests replace it.
type commandRunner func(name string, args ...string) error

func execRunner(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return cmd.Run()
}

// runSetup is the setup command for a machine installed from the package: it writes the server address where
// the service reads it, switches the machine to boot into the kiosk screen when asked to, and (re)starts the
// service. It says what it does as it does it and changes nothing it was not asked to.
func runSetup(args []string, stdout, stderr io.Writer, run commandRunner) int {
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	fs.SetOutput(stderr)
	server := fs.String("server", "", "server URL (https)")
	envFile := fs.String("env-file", defaultEnvFile, "file the service reads its server address from")
	kiosk := fs.Bool("kiosk", false, "boot this machine into the kiosk screen (systemctl set-default graphical.target)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *server == "" || fs.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: mestra-agent setup --server https://… [--kiosk] [--env-file FILE]")
		return 2
	}
	if err := client.ValidateBaseURL(*server); err != nil {
		fmt.Fprintf(stderr, "mestra-agent: %v\n", err)
		return 2
	}
	if err := writeEnvFile(*envFile, *server); err != nil {
		fmt.Fprintf(stderr, "mestra-agent: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "Wrote %s (MESTRA_AGENT_SERVER=%s).\n", *envFile, *server)

	steps := [][]string{}
	if *kiosk {
		steps = append(steps, []string{"systemctl", "set-default", "graphical.target"})
	}
	steps = append(steps,
		[]string{"systemctl", "enable", "mestra-agent.service"},
		[]string{"systemctl", "restart", "mestra-agent.service"})
	for _, s := range steps {
		fmt.Fprintf(stdout, "Running: %s\n", join(s))
		if err := run(s[0], s[1:]...); err != nil {
			fmt.Fprintf(stderr, "mestra-agent: %s: %v\n", join(s), err)
			return 1
		}
	}
	if *kiosk {
		fmt.Fprintln(stdout, "This machine now boots into the kiosk screen. The pairing code appears on the screen after the service starts.")
	} else {
		fmt.Fprintln(stdout, "The boot target was not changed. Run setup again with --kiosk to boot into the kiosk screen.")
	}
	return 0
}

func join(s []string) string {
	out := s[0]
	for _, a := range s[1:] {
		out += " " + a
	}
	return out
}

// writeEnvFile sets MESTRA_AGENT_SERVER in the file and keeps every other line (a proxy, comments), by writing
// a temporary file and renaming it.
func writeEnvFile(path, server string) error {
	var lines []string
	old, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	for line := range strings.Lines(string(old)) {
		line = strings.TrimRight(line, "\r\n")
		if strings.HasPrefix(strings.TrimSpace(line), "MESTRA_AGENT_SERVER=") {
			continue
		}
		lines = append(lines, line)
	}
	lines = append(lines, "MESTRA_AGENT_SERVER="+server)
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".agent.env-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = io.WriteString(tmp, strings.Join(lines, "\n")+"\n")
	if err == nil {
		err = tmp.Chmod(0o600) // it may hold proxy credentials; systemd reads it as root, for both units
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
