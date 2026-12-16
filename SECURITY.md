# Security Policy

[Français](SECURITY_fr.md)

## Supported versions

This project has no tagged release. Security fixes apply to the latest commit of the `main` branch only.

## Reporting a vulnerability

Please do not post details in a public issue.

Use GitHub private reporting: **Security** tab, then **Report a vulnerability**.
If that button is missing, open an issue asking for a private contact, with no technical details.

Include the affected file, the commit, steps to reproduce and the impact.
Do not include data from a private infrastructure: use a made-up topology.

This project aims to acknowledge reports within 14 days, with no guaranteed time to a fix.

## Scope

Examples of what is in scope:

- unintended code execution or file writing caused by a topology file;
- script injection into a generated HTML report;
- terminal control sequences injected into a text report;
- a topology file crafted to exhaust memory or time;
- a secret or sensitive infrastructure detail in the repository or its history.

A wrong or missing audit finding is not a vulnerability: please open a regular issue.
Vulnerabilities in PyYAML, pyvis or Grid'5000 should be reported to their own maintainers.

## Using the tool safely

- An audit with no CRITICAL finding does not guarantee that an infrastructure is secure. The rules mainly cover architecture, resources and redundancy.
- Text reports print values from the topology file without filtering. Be careful with files from untrusted sources.
- With `--format html` and no `--output`, the report is written next to the input file and replaces any file of the same name.
- HTML reports load fonts from Google Fonts: opening one sends a request to Google.
- Reports and topology files can describe your infrastructure in detail. Review them before sharing.
