# Making a release

## Once: the signing key

Keep it on your own computer, never in the repository or in CI.

1. Make the key outside the repository; choose a long passphrase:
   `openssl genpkey -algorithm ed25519 -aes-256-cbc -out serverqalqon-release.key`
2. Make the public key: `openssl pkey -in serverqalqon-release.key -pubout -out serverqalqon-release.pub`
3. Store the key and one offline backup (an encrypted USB stick). A lost or leaked
   key means a new key in `install.sh` and telling every user.

4. Commit `serverqalqon-release.pub` to the repository, and put its middle line into
   `PUBLIC_KEY` in `install.sh`. Both must be the same key, this prints `1`:
   `grep -cF "$(sed -n 2p serverqalqon-release.pub)" install.sh`

## Every release

1. Choose the version `vMAJOR.MINOR.PATCH` (exactly this form) and write down what changed.
2. Tag a commit whose CI is green and push: `git tag -a vX.Y.Z -m vX.Y.Z && git push origin vX.Y.Z`
3. Wait for the Release workflow. It leaves a **draft** release.
4. Build the same tag on your own computer, with the Go version of `go.mod`:

       git clone --branch vX.Y.Z https://github.com/Yescrypt/ServerQalqon.git ~/serverqalqon-release
       cd ~/serverqalqon-release
       git rev-parse 'vX.Y.Z^{commit}'

   That must be the commit you have tagged in step 2 (run the same command in
   your own repository). If not, somebody has moved the tag: STOP.

       packaging/build-deb.sh X.Y.Z amd64 dist
       packaging/build-deb.sh X.Y.Z arm64 dist

5. Download what CI built into another folder and compare:

       gh release download vX.Y.Z -D ci
       (cd ci && sha256sum -c SHA256SUMS)
       (cd dist && LC_ALL=C sha256sum -- serverqalqon_* >SHA256SUMS)
       diff dist/SHA256SUMS ci/SHA256SUMS

   **If anything differs, STOP. Do not sign.** Find the reason first (other Go,
   dpkg or xz version, or a changed file in CI). Building in an `ubuntu:24.04`
   container gives the same tools as CI.
6. Sign **your own** list, not the one of CI:
   `openssl pkeyutl -sign -rawin -inkey serverqalqon-release.key -in dist/SHA256SUMS -out SHA256SUMS.sig`
7. Check the signature:
   `openssl pkeyutl -verify -pubin -inkey serverqalqon-release.pub -rawin -in dist/SHA256SUMS -sigfile SHA256SUMS.sig`
8. Upload it: `gh release upload vX.Y.Z SHA256SUMS.sig`
9. Write the changelog into the release notes and remove the "not signed" line.
   If the release closes a security hole, put `[security]` in the title:
   installed copies then tell their owner at once.
10. Publish the draft.
11. Put the new version into `VERSION` in `install.sh` (without `v`), in a commit of
    its own. Not earlier: the script would look for files that are not there yet.
12. Run the one line from the README on a clean server, and on one with the old version.
