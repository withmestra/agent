// SPDX-License-Identifier: Apache-2.0

// Command mestra-agent-launch starts the installed agent. The service runs it instead of the agent: it picks
// the version to start, counts the starts of a new version that has not confirmed itself, and goes back to
// the previous version when it never does. It is small on purpose and is never updated by the agent.
//
// Everything after the command name goes to the agent unchanged. The install root is the directory the
// launcher itself is in, or $MESTRA_AGENT_ROOT.
package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"withmestra.com/agent/update/layout"
)

// rootEnv overrides the install root.
const rootEnv = "MESTRA_AGENT_ROOT"

func main() {
	root := os.Getenv(rootEnv)
	if root == "" {
		exe, err := os.Executable()
		if err != nil {
			fmt.Fprintf(os.Stderr, "mestra-agent-launch: %v\n", err)
			os.Exit(1)
		}
		root = filepath.Dir(exe)
	}
	os.Exit(launch(root, os.Args[1:], os.Environ(), execReal, os.Stderr))
}

// execFunc replaces the process with the program at path. It only returns on failure.
type execFunc func(path string, argv, env []string) error

// launch decides which agent to start and starts it. It returns an exit code only when it could not start one.
func launch(root string, args, env []string, run execFunc, stderr io.Writer) int {
	path, problems := layout.Layout{Root: root}.Prepare()
	for _, p := range problems {
		fmt.Fprintf(stderr, "mestra-agent-launch: %v\n", p)
	}
	if path == "" {
		fmt.Fprintf(stderr, "mestra-agent-launch: no agent is installed under %s\n", root)
		return 1
	}
	err := run(path, append([]string{path}, args...), env)
	fmt.Fprintf(stderr, "mestra-agent-launch: start %s: %v\n", path, err)
	return 1
}
