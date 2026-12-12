# Releasing

Releases are published to Maven Central by the `Release` workflow when a tag `v*` is pushed.

## One-time setup

1. Sign in at [central.sonatype.com](https://central.sonatype.com) with the GitHub account `nyszyedel`. The
   namespace `io.github.nyszyedel` is verified automatically for GitHub sign-ins.
2. Generate a user token under *View Account* → *Generate User Token*.
3. Create a GPG key and publish it:

   ```bash
   gpg --quick-generate-key "nyszyedel" ed25519 sign 0
   gpg --keyserver keyserver.ubuntu.com --send-keys <KEY_ID>
   ```

4. Add these repository secrets under *Settings* → *Secrets and variables* → *Actions*:

   | Secret | Value |
   |---|---|
   | `CENTRAL_USERNAME` | username of the user token |
   | `CENTRAL_TOKEN` | password of the user token |
   | `GPG_PRIVATE_KEY` | output of `gpg --armor --export-secret-keys <KEY_ID>` |
   | `GPG_PASSPHRASE` | passphrase of the key |

## Release

1. Set the release version in `pom.xml`, e.g. `1.0.0`, and update the version in `README.md`.
2. Commit, tag and push:

   ```bash
   git tag v1.0.0
   git push origin main v1.0.0
   ```

3. The workflow signs the artifacts, uploads them and waits until Maven Central has published them. It can take a
   while until they show up in search.
4. Set the next development version, e.g. `1.1.0-SNAPSHOT`.

JitPack keeps building tags as before, so `com.github.nyszyedel:spring-security-inspector` stays available.
