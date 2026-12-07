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

Then, in the repository's settings, give the `release` environment a
required reviewer and limit it to tags `v*`: only a release someone approved
can use the key, and a workflow on another branch cannot read it. The key
has no password (`-W`), as the workflow signs unattended, so the secret
alone signs.

Commit `minisign.pub` here; keep `kontor-release.key` offline.
