# Release signing

`minisign.pub` is the public half of the key that signs each release's
`SHA256SUMS` (spec doc 17 W15). Its secret half is the repository secret
`MINISIGN_SECRET_KEY`, held by the project's owners; the release workflow
refuses to publish without it, and checks its signature against this file.

To check a release:

```text
minisign -V -p minisign.pub -m SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
```

To make the key (once, on the owner's machine, never in CI):

```text
minisign -G -W -p minisign.pub -s kontor-release.key
gh secret set MINISIGN_SECRET_KEY -R Kontordb/kontor < kontor-release.key
```

Commit `minisign.pub` here; keep `kontor-release.key` offline.
