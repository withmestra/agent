// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package main

import "errors"

func execReal(string, []string, []string) error {
	return errors.New("the launcher needs a Unix system to replace its own process")
}
