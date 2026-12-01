# sbom-action

A composite GitHub Action that generates a CycloneDX SBOM for a container image you just pushed to
GHCR, adds the npm libraries a bundler compiled into it, marks which packages the app's developers
chose, and attaches the SBOM to the image's digest. The image's own manifest is not changed.

It holds no secrets and is public so repositories in any GitHub organisation can use it.

## Use

```yaml
- uses: ControlC-io/sbom-action@v1.1.1
  with:
    image: ghcr.io/owner/name@sha256:...   # required, the pushed digest
    app-path: apps/api                     # folder of the deployed app's package.json (default .)
    lockfile: pnpm-lock.yaml               # or package-lock.json, or none; default: whichever is in the checkout root
    token: ${{ github.token }}             # default; needs packages: write
```

The job needs `permissions: packages: write` and a checkout of the repository (for the lockfile).
Run it only after an image was actually pushed.

**An image without an npm project** (say `FROM nginx:alpine` plus a config file): set
`lockfile: none`. Steps 2 and 3 below are skipped and Syft's image SBOM (OS packages and anything
else installed in the image) is attached as-is, same format and artifact type. No checkout is needed.
An empty `lockfile` still auto-detects and fails if neither lockfile is in the checkout root.

## What it does

1. Syft (pinned; from the Actions cache, or downloaded: see [Installing Syft](#installing-syft)) scans
   the pushed image: OS packages, runtimes, anything installed in the image.
2. Syft scans the checkout, which reads the lockfile.
3. `merge.mjs` computes the app's **production** dependency closure from the `package.json` files
   and the lockfile, `pnpm-lock.yaml` (v9) or `package-lock.json` (v2/v3), chosen by file name (the app's `dependencies`, `optionalDependencies`, `peerDependencies`, plus the
   same for each `workspace:` package it uses, and everything those pull in). Lockfile libraries in
   that closure and missing from the image scan are added. devDependencies are left out.
   If a pnpm lockfile has no snapshot for a package the closure reaches, the run shows a warning
   naming the package and the lockfile; the libraries under it are then not marked as bundled.
4. ORAS attaches the result with artifact type `application/vnd.cyclonedx+json`, then prints
   `oras discover` so the build log shows it.

## What is in the SBOM

- The OS is a component of `type: "operating-system"` (Syft: `alpine`, `debian`, ...). Node and other
  runtimes Syft finds are components too (Node: `type: "application"`, `pkg:generic/node@...`).
- **Direct**: the top-level `dependencies[]` entry whose `ref` is `metadata.component.bom-ref` lists
  the `bom-ref` of each package named in the app's `package.json` or in a workspace package's it uses.
  Workspace packages themselves are never listed.
- **Bundled**: each library added from the lockfile has
  `properties: [{ "name": "controlc:bundled", "value": "true" }]`.
- Image components pass through untouched.

## How the SBOM is found

**Tag `sha256-<hex>`.** GHCR does not support the OCI referrers API: checked in this repository's
self-test, `GET /v2/<repo>/referrers/<digest>` answered **404**. ORAS therefore falls back to the
referrers tag schema, which GHCR serves: `GET /v2/<repo>/manifests/sha256-<hex>` answered **200**
with an OCI image index.

To find the SBOM for an image `ghcr.io/owner/name@sha256:<hex>`:

1. Get a registry token (`https://ghcr.io/token?service=ghcr.io&scope=repository:owner/name:pull`,
   basic auth with a token that can read the package).
2. `GET https://ghcr.io/v2/owner/name/manifests/sha256-<hex>` with
   `Accept: application/vnd.oci.image.index.v1+json`. The index's `manifests[]` lists each attached
   artifact with its `artifactType`; pick the one with `application/vnd.cyclonedx+json`
   (if several, the newest by `annotations["org.opencontainers.image.created"]`).
3. `GET .../manifests/<that digest>`: its `layers[0].digest` is the SBOM blob, fetched from
   `.../blobs/<digest>`.

The self-test run proving this: see the Actions tab, workflow `self-test`.

## Installing Syft

GitHub now and then refuses the download of a release asset. The installer this action used before
logged `received HTTP status=618` for the release's checksums file and had no second try, so a build
failed although its image was pushed. `install-syft.sh` therefore:

- downloads nothing when Syft's archive is already there: restored from the Actions cache (key
  `sbom-action-syft-<version>-<runner.os>-<runner.arch>`, for example
  `sbom-action-syft-1.57.1-Linux-X64`), or left by an earlier use of the action in the same job. The
  cache is saved right after a download, not at the end of the job;
- otherwise downloads the archive, and nothing else, up to five times, with a pause that grows from
  15 to 60 seconds, each try getting a new link from GitHub. The tries take turns: the `gh` CLI with
  the job's token (every GitHub-hosted runner has both), then `curl` on the public link, so that
  what fails one way only is not asked for five times the same way. The token is not what avoids
  the refusal, which has been reported for `gh release download` too: the cache and the new tries
  are;
- stops a download after two minutes and counts it as a failed try (`curl` always; `gh` where the
  runner has the `timeout` command, which Linux runners do);
- unpacks an archive only if its SHA-256 is the one `syft.sha256` pins, whether it was just
  downloaded or comes from the cache. The checksums come with the action, not from the release.

That check covers the archive, not the cache as a whole. Restoring a cache entry writes files, as
with any use of `actions/cache`: the cache is as trustworthy as the workflows that can write it,
those of the same branch and of the default branch.

A run finds the caches of its own branch and of the default branch; a pull request's run, those of
its base branch too. The first jobs after a change of version, or after seven days without a run,
download. When several jobs start together without a cache, each downloads and one saves the
archive; the cache step of the others then warns that the key is taken, which is expected.

If the cache ever holds something else than the pinned archive, the action warns, does not use it and
downloads. A cache entry is never overwritten, so the warning comes back on every run until the entry
is deleted (`gh cache delete sbom-action-syft-1.57.1-Linux-X64`).

The action's output `syft-downloaded` is `true` when that use of the action downloaded Syft, and
`false` when the archive was already there.

ORAS is still installed by `oras-project/setup-oras`, which downloads it from its GitHub release on
every job, tries three times and checks it against a checksum it carries. That download has not
been seen to fail.

**To change the version of Syft**: write it in `action.yml` (step "Which Syft") and replace the lines
of `syft.sha256` with those of the new release's `syft_<version>_checksums.txt`. A unit test fails
while the file names there are not those of that version. The checksums themselves are checked by
the self-test, which downloads the Linux x64 archive.

## Self-test

`.github/workflows/self-test.yml` builds a throwaway image from `fixtures/workspace` (a small pnpm
workspace: `@fx/api` depends on `fastify` and the workspace package `@fx/schema`, which depends on
`zod`; `vitest` is a dev dependency), runs the action, and checks that exactly one CycloneDX artifact
is attached, that `vitest` is absent and an OS component is present, and which lookup GHCR supports.
It then builds `fixtures/image-only` (Alpine plus a config file), runs the action with
`lockfile: none`, and checks that exactly one CycloneDX 1.6 artifact with the Alpine OS component and
no bundled libraries is attached. Last, it checks that Syft is installed once: the second use of the
action in the job must say `syft-downloaded: false`, and so must a second job, on a new machine, which
can only have found the archive in the Actions cache.

`node --test` runs the unit tests of `merge.mjs` and of `install-syft.sh` (Node 22, no dependencies;
the downloads are played by stand-ins for `gh` and `curl` that fail when a test asks them to). One
of them checks that `syft.sha256` names the archives of the version `action.yml` installs.

## Limits

- Linux and macOS runners, x64 or arm64: the runners whose Syft archive `syft.sha256` pins.
- pnpm lockfile v9 and npm `package-lock.json` v2/v3 only. Yarn and others are not read; the action
  fails with a clear message. For npm, dev-only entries (`dev: true`) are left out and workspace
  packages (`link: true`) are followed.
