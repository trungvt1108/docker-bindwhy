# Maintainer release procedure

Run the commands in Bash with git, gh, jq, curl, sha256sum, pipx and uv available. Start from the repository root on native Linux. Record the kernel, CPU, Engine, filesystem, dependencies and commit SHA. Keep private drafts outside tracked paths. The expected owner is trungvt1108. Confirm the account in the browser and through gh before creating a repository. If a remote exists, check it against the intended owner before proceeding.

```sh
git config --get user.name
git config --get user.email
git status -sb
git remote -v
git branch --show-current
gh auth status
gh api user --jq .login
git check-ignore local_launch_notes/reddit.md
git add -- .github .gitattributes .gitignore CHANGELOG.md CONTRIBUTING.md LICENSE MANIFEST.in README.md SECURITY.md docs pyproject.toml scripts src tests
git diff --cached --check
git diff --cached --stat
git diff --cached
git commit -m "Prepare BindWhy 0.1.0 for native Docker verification"
git show -s --format='%an <%ae> %h %s'
```

After reviewing the staged files and author, and only when publication is authorized, create the repository if absent. For an existing repository without origin use the remote command below.

```sh
repo=trungvt1108/docker-bindwhy
# For a missing repository after verifying ownership, first run the next line without the leading hash.
# gh repo create "$repo" --public
gh repo view "$repo" || exit 1
if ! git remote get-url origin >/dev/null 2>&1; then git remote add origin "https://github.com/$repo.git"; fi
git remote get-url origin
test "$(git remote get-url origin)" = "https://github.com/$repo.git" || exit 1
git push -u origin main
gh repo edit "$repo" --description 'Diagnose Docker bind mount permission denied errors on Linux. See which UID, GID, ACL or directory blocks access.'
gh api --method PUT "repos/$repo/topics" -f 'names[]=docker' -f 'names[]=docker-compose' -f 'names[]=docker-volumes' -f 'names[]=bind-mount' -f 'names[]=permission-denied' -f 'names[]=file-permissions' -f 'names[]=linux' -f 'names[]=linux-permissions' -f 'names[]=container-security' -f 'names[]=uid' -f 'names[]=gid' -f 'names[]=posix-acl' -f 'names[]=docker-security' -f 'names[]=troubleshooting' -f 'names[]=cli' -f 'names[]=devops' -f 'names[]=sysadmin' -f 'names[]=self-hosted'
gh api "repos/$repo/topics" --jq '.names'
gh run list --workflow ci.yml --limit 5
```

Use [the lab guide](testing.md) and execute every verification gate on the release revision. Review every fixture, including immutable controls, false verdict counts and blocker attribution. Ensure scripts/native.sh succeeds with zero skips. Record the real GIF before the tag. Use a trusted installed executable in the administrator environment.

```sh
sudo bash scripts/demo.sh /var/tmp/bindwhy.tty
python scripts/render_demo.py /var/tmp/bindwhy.tty /path/to/monospace.ttf
ffprobe -v error -show_entries stream=width,height,duration docs/assets/demo.gif
```

Inspect the last frame and compare the README rendering locally and on GitHub. Compare the linked image and terminal transcript, update the changelog and resolve all verification notes. Rebuild in a clean checkout, check the package and repeat acceptance. Commit reviewed changes and push main. Confirm a successful Verify run on the exact revision.

```sh
gh run list --workflow ci.yml --commit "$(git rev-parse HEAD)"
git status --porcelain
git rev-parse HEAD
git ls-remote origin refs/heads/main
```

Create the GitHub environment **pypi** in Settings → Environments. Require maintainer approval, restrict deployment to protected release tags and protect tag creation. Enable private vulnerability reporting. In [PyPI publishing settings](https://pypi.org/manage/account/publishing/) add a pending GitHub publisher for a new distribution. For an existing distribution use project settings after confirming ownership. Set project **docker-bindwhy**, owner **trungvt1108**, repository **docker-bindwhy**, workflow **release.yml**, environment **pypi**. Review [PyPI's instructions](https://docs.pypi.org/trusted-publishers/creating-a-project-through-oidc/). The publish job requests a short-lived OIDC credential after the tag gate and environment approval.

Only after local and remote gates pass, compare HEAD with main, ensure the tree is clean and issue the following release commands. A pushed version tag initiates publication.

```sh
test "$(bindwhy --version)" = 'BindWhy 0.1.0' && test -z "$(git status --porcelain)" && test "$(git rev-parse HEAD)" = "$(git rev-parse origin/main)" && git tag -a v0.1.0 -m 'BindWhy 0.1.0'
git push origin refs/tags/v0.1.0
gh run list --workflow release.yml --limit 3
gh run watch "$(gh run list --workflow release.yml --branch v0.1.0 --json databaseId --limit 1 --jq '.[0].databaseId')"
gh release view v0.1.0
mkdir -p dist/released
gh release download v0.1.0 -D dist/released
(cd dist/released && sha256sum --check SHA256SUMS)
curl -fsS https://pypi.org/pypi/docker-bindwhy/0.1.0/json | jq -r '.urls[] | [.digests.sha256,.filename] | join("  ")' | (cd dist/released && sha256sum --check -)
```

Compare both archive names and hashes. On a fresh native Linux host with pipx and uv available, verify the distribution through both tool installers.

```sh
pipx install docker-bindwhy
bindwhy --version
docker-bindwhy --help
uvx --no-cache docker-bindwhy --version
uvx docker-bindwhy nextcloud /data/uploads --write
```

Check the target and worker selection against the verified fixture. If an upload succeeded and GitHub release creation failed, recover from the checked workflow artifact, verify checksums and complete only the missing GitHub step. PyPI versions are immutable.
