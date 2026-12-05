# Contributing

Thanks for helping.

## Changing code

- Every Go file starts with `// SPDX-License-Identifier: Apache-2.0`.
- Tests must not depend on the speed of the machine or the clock. Inject the clock and the sleeper; do not use `time.Sleep` or timeouts to wait for something to happen.
- Run `go vet ./...` and `go test ./...` before you send a change. They also run on macOS, Linux and Windows when you open a pull request.
- Sign off every commit (see below).
- Run `scripts/scrub.sh`. It fails if the repository mentions anything internal to the people who publish it.

## Sign off your commits

Every commit must be signed off under the [Developer Certificate of Origin](DCO) (DCO). The DCO is a short statement that you wrote the contribution, or otherwise have the right to submit it under the project's licence. Read it before your first contribution.

To sign off, add a `Signed-off-by` line to each commit message, using the name and email you commit as:

```
Signed-off-by: Alex Example <alex@example.com>
```

Git adds it for you with `-s`:

```sh
git commit -s -m "Add the example change"
```

If you forgot, `git commit --amend -s` fixes the last commit, and `git rebase --signoff origin/main` fixes every commit on your branch. A check on each pull request (the `dco` job) fails until every commit carries a sign-off that matches its author.

There is no contributor licence agreement to sign. The sign-off is the whole agreement.

## Licence

By sending a change you agree that it is licensed under the Apache License 2.0, as the rest of the repository is.
