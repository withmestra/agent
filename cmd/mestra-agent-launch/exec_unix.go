// SPDX-License-Identifier: Apache-2.0

//go:build unix

package main

import "syscall"

func execReal(path string, argv, env []string) error { return syscall.Exec(path, argv, env) }
