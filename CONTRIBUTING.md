# Contributing

Thanks for helping.

## Changing code

- Every Go file starts with `// SPDX-License-Identifier: Apache-2.0`.
- Tests must not depend on the speed of the machine or the clock. Inject the clock and the sleeper; do not use `time.Sleep` or timeouts to wait for something to happen.
- Run `go vet ./...` and `go test ./...` before you send a change. They also run on macOS, Linux and Windows when you open a pull request.
- Run `scripts/scrub.sh`. It fails if the repository mentions anything internal to the people who publish it.

## Licence

By sending a change you agree that it is licensed under the Apache License 2.0, as the rest of the repository is.
