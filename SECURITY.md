# Security Policy

## Supported versions

| Version | Supported |
|---------|-----------|
| 1.x     | Yes       |
| < 1.0   | No        |

## Reporting a vulnerability

**Please do not report security vulnerabilities through public GitHub issues, discussions or pull requests.**

Report them privately through GitHub's
[private vulnerability reporting](https://github.com/hoseininjast/laravel-security-scan/security/advisories/new)
(Security tab → "Report a vulnerability").

Please include:

- the affected version(s),
- a description of the issue and its impact,
- steps or a minimal proof of concept to reproduce it.

You can expect an acknowledgement within **5 working days** and a status update at least every **14 days** until the
issue is resolved. Once a fix is released we will publish a GitHub Security Advisory (and request a CVE where
appropriate), crediting you unless you prefer otherwise.

## What counts as a vulnerability in this package

This package is a scanner that runs in your development and CI environments. Examples of issues we treat as security
vulnerabilities:

- The scanner writes or modifies files, executes application code (controllers, closures, gates, models) or makes
  network requests other than the documented `composer audit` call.
- Scan output (table, JSON, SARIF or baseline) discloses secrets, e.g. the value of `APP_KEY` or `.env` contents.
- Crafted project files (code, config, `composer audit` output) cause code execution or command injection in the
  scanner.

## What is not a vulnerability

- A check that misses a problem (false negative) or reports a non-problem (false positive). Please open a normal issue
  for these; they are important, but they are accuracy bugs, not vulnerabilities in this package.
- Vulnerabilities in **your application** found by this scanner. Fix them in your application.
- Advisories for dependencies of this package that do not affect how it is used. `composer audit` will tell you about
  those.
