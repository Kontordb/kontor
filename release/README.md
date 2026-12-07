# Release signing

`minisign.pub` is the public half of the key that signs each release's
`SHA256SUMS` (spec doc 17 W15). Its secret half is `MINISIGN_SECRET_KEY`, a
secret of the repository's `release` environment, held by the project's
owners; the release workflow refuses to publish without it, and checks its
signature against this file.

To check a release:

```text
minisign -V -p minisign.pub -m SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
```

`minisign -V` prints the signature's trusted comment, `Kontor v<version>`:
check that it names the release you downloaded, so that an older signed
release cannot pass for it.

To make the key (once, on the owner's machine, never in CI):

```text
minisign -G -W -p minisign.pub -s kontor-release.key
gh api -X PUT repos/Kontordb/kontor/environments/release
gh secret set MINISIGN_SECRET_KEY -R Kontordb/kontor --env release < kontor-release.key
```

Then limit the `release` environment to tags `v*`, so that a workflow on a
branch cannot read the key:

```text
gh api -X PUT repos/Kontordb/kontor/environments/release \
  -F 'deployment_branch_policy[protected_branches]=false' \
  -F 'deployment_branch_policy[custom_branch_policies]=true'
gh api -X POST repos/Kontordb/kontor/environments/release/deployment-branch-policies \
  -f name='v*' -f type=tag
```

Where the plan allows it, give the environment a required reviewer too.
Kontordb/kontor's does not, for a private repository: pushing a tag `v*`
is the approval, and whoever may push tags can publish a signed release.
The key has no password (`-W`), as the workflow signs unattended, so the
secret alone signs.

Commit `minisign.pub` here; keep `kontor-release.key` offline.
