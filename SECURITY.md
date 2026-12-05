# Security

This program runs on signage devices, fetches and runs content, and can restart or reboot the machine it is on, so security reports matter.

## Reporting a problem

Use GitHub's private vulnerability reporting (the "Report a vulnerability" button under this repository's Security tab), or email **security@withmestra.com**. Please do not open a public issue for a security problem.

Include what you found, how to reproduce it, and the version (`mestra-agent version`).

We will reply within a few working days, and tell you when it is fixed.

## What counts

Anything that lets a configuration, an update or a reply from a server go beyond its limits, for example:

- a message that is accepted without a valid signature, or that is replayed;
- a download that is run or installed without its checksum being verified;
- a way for a web page, or another device on the network, to reach the local device interface without permission;
- a reply that makes the agent read or wait without limit, or use unbounded memory.

## Supported versions

The latest release is supported.
