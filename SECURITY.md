# Security policy

Report a vulnerability privately to the repository owner through GitHub's **Report a vulnerability** under Security. If private reporting is unavailable, request a private contact channel from the maintainer with no vulnerability details. Allow time to confirm the issue and coordinate a fix before public disclosure.

Include a reduced disposable reproduction, version, platform, impact and expected access boundary. Remove tokens, passwords, private paths, registry credentials, environment files, full inspect data and real workloads. Reports about terminal injection, escaping the container view, information disclosure, unintended mutation, unsafe remediation or false permission decisions are in scope. Start with the most recent release or development branch.

BindWhy relies on trusted local Docker and procfs, trusted executable locations and stable filesystem metadata. Docker socket access can convey administrator-equivalent authority. Verify the entire executable chain before elevated inspection. Review suggestions manually against live ownership, ACL, mount and alias state. Keep reports private until sanitized.
