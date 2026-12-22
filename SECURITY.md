# Security policy

Ciphermend is a research preview. Evaluate the latest preview on a test repository before granting access to sensitive code or enabling pull requests.

## Report a security issue

For a suspected vulnerability in Ciphermend itself, use **Security → Report a vulnerability** on the project's GitHub repository. If that option is unavailable, open a public issue asking for a private contact channel without describing the vulnerability.

Include the affected version or commit, the component, expected behavior and a minimal reproduction using synthetic data. Remove credentials, private repository names, customer code, inventory exports and controller state. Keep the report and reproduction private while maintainers investigate.

To report a problem in a dependency or in a repository scanned by Ciphermend, follow the affected project's disclosure policy.

## Evaluate the preview

Start with [inventory](docs/native-inventory.md). Keep the controller's `publish` setting off until you have reviewed the repository's CI and the [operator guide](docs/github.md). Even with publication disabled, configured services can receive requests and workers can run validation. Use a clean checkout containing no secrets. Protect inventory reports, logs and backups as private project data.
