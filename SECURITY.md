# Security and privacy

Veyltrace is intended for one person using a trusted computer. Keep the server bound to loopback. It has no multi-user authentication or encrypted database. Do not expose it through a tunnel, public reverse proxy or shared network.

- Use sanitized logs whenever possible. Rows can contain account names, IP addresses and free-text details. Remove secrets before importing.
- Store the working folder and exports privately. Reports can contain the full timeline and review notes. Temporary mode removes the working database on normal exit. Downloads, backups and files left by an abnormal exit may remain.
- Treat a finding as a reason to investigate. Verify the cited records before taking action outside the application.

## Reporting a problem

Use GitHub's **Report a vulnerability** option if it is available on the repository. Otherwise contact the maintainer privately through a contact method listed on their [GitHub profile](https://github.com/WHYBLANCKK). If no private channel is available, open an issue requesting one without disclosing the security details.

Include the affected commit, platform, expected behavior and a minimal fictional example. Keep real logs, tokens, databases and private reports out of issues and pull requests.
