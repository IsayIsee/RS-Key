# Releases & verification

Releases live on the [GitHub Releases](https://github.com/IsayIsee/RS-Key/releases)
page. Each is cut from a `v*` git tag by the
[release workflow](https://github.com/IsayIsee/RS-Key/blob/my_main/.github/workflows/release.yml).
It builds every artifact reproducibly, hashes it, and signs the manifest. It
runs only at the tag it releases: a run started by hand from a branch, or from
another tag, stops before it builds anything. A run started by hand uses the
workflow file at the ref it starts from, though, and the tags published up to
v0.4.11 carry one without that test. A run started at one of them can still
build another tag, signed under the old tag's name; the tag pin in step 1 below
refuses it, and so does `gh attestation verify --source-ref`
([supply-chain.md](supply-chain.md#3-build-provenance-github-attestation),
step 3).

## What a release contains

> **This fork** publishes only the images for the boards it has adapted: the
> GEEK (`display-keys` and its two posture variants) and the 2" touch display
> (`display-lcd2` and its two posture variants). The wider table below describes
> upstream's full release set,
> which this fork does not publish.

- **Six firmware images**: `rs-key-<tag>-<flavor>.uf2`. Every published image
  requires a physical touch; the `no-touch` test builds are never released (a
  signed presence-bypass asset would remove the consent gate):

  | flavor | flags | use |
  |---|---|---|
  | `default` | touch | the normal build; start here |
  | `pqc` | + advertise-pqc | advertises all three ML-DSA sets in getInfo (breaks old Firefox) |
  | `fips` | + fips-profile | the locked FIPS-style policy ([guides/fips.md](guides/fips.md)) |
  | `fips-pqc` | + both | |
  | `strong-pin` | + strong-pin | 6-code-point PIN floor + trivial-PIN block ([build.md](build.md), [threat-model.md](threat-model.md)) |
  | `strong-pin-pqc` | + both | |
  | `always-uv` | + always-uv | bakes CTAP 2.1 `alwaysUv` on: user verification (a PIN) for every operation, U2F disabled. Set a PIN after flashing ([build.md](build.md)) |
  | `always-uv-pqc` | + both | |
  | `strict-up` | + strict-up | **not spec-conformant:** a touch on *every* assertion, so a WebAuthn `allowCredentials` login asks for two touches ([build.md](build.md)). Pick it only if you want that stricter stance |
  | `strict-up-pqc` | + both | |
  | `display` | + display | experimental trusted-display build (Waveshare RP2350-Touch-LCD-2.8, [guides/display.md](guides/display.md)) |
  | `display-keys` | + display-keys, `BOARD=waveshare-geek` | experimental touchless screen + button build (Waveshare RP2350-GEEK: ambient status, one-key confirm, no-host idle menu; [guides/display.md](guides/display.md)) |
  | `display-keys-strong-pin` | + display-keys,strong-pin | the GEEK image with the 6-code-point PIN floor + trivial-PIN block ([build.md](build.md)) |
  | `display-keys-always-uv` | + display-keys,always-uv | the GEEK image with CTAP 2.1 `alwaysUv` baked on (a PIN for every operation; U2F disabled) |
  | `display-lcd2` | + display, `BOARD=waveshare-touch-lcd-2` | experimental trusted-display build for the Waveshare RP2350-Touch-LCD-2" (240×320 ST7789T3 + CST816D touch; [guides/display.md](guides/display.md)) |
  | `display-lcd2-strong-pin` | + display,strong-pin, `BOARD=waveshare-touch-lcd-2` | the 2" image with the 6-code-point PIN floor + trivial-PIN block ([build.md](build.md)) |
  | `display-lcd2-always-uv` | + display,always-uv, `BOARD=waveshare-touch-lcd-2` | the 2" image with CTAP 2.1 `alwaysUv` baked on (a PIN for every operation; U2F disabled) |
  | `2mb` | `FLASH_SIZE=2M KVMAIN=896K` | 2 MB boards (Seeed XIAO RP2350, Waveshare RP2350-Zero-CM) |
  | `16mb` | `FLASH_SIZE=16M` | 16 MB boards (e.g. TenStar RP2350-USB) |
  | `romu` | `BOARD=romu` | Bitmerse Romu's 2 MiB flash, discrete RGB and capacitive touch |
  | `strict-config` | + strict-config | the historical strict admin-write posture: config writes stay presence/PIN-gated and the ungated transport writes are refused ([build.md](build.md), [threat-model.md](threat-model.md)). The `default` build is now the permissive full-ykman admin surface |

  All six present the default **RS-Key** USB identity: `0x1209:0xF1D2` from
  this fork's next build; releases through v0.4.11-isk.* used the test PID
  `0x1209:0x0001`. For the
  YubiKey-interop identity, build `VIDPID=Yubikey5` yourself ([build.md](build.md)).
- **`SHA256SUMS`**: a checksum for every image and the SBOM.
- **`SHA256SUMS.sigstore.json`**: a keyless [cosign](https://docs.sigstore.dev/)
  signature of `SHA256SUMS` (sigstore/Fulcio; the signer is the reusable build
  workflow's GitHub OIDC identity, `release-build.yml`, see the verify step
  below; logged in Rekor). Releases up to and including v0.4.10 carry the same
  file under the older name `SHA256SUMS.cosign.bundle` — identical bytes, and
  `.sigstore.json` is simply the canonical extension for what it always was
  (`application/vnd.dev.sigstore.bundle.v0.3+json`). Those releases are immutable
  and cannot be renamed in place, so both names exist in the wild.
- **`rs-key-<tag>.intoto.jsonl`**: the build-provenance attestation, as a file.
  The authoritative copy stays in GitHub's attestation API and in Rekor; this one
  is for checking a download offline.
- **`rs-key-<tag>-sbom.cdx.json`** and **`rs-key-<tag>-sbom-nonsecure.cdx.json`**:
  CycloneDX bills of materials for the Secure and Non-secure dependency trees.

> **The images are UNSIGNED for secure boot.** The cosign signature attests *who
> built them*, not the boot seal. On a secure-boot device you seal an image with
> your own key before flashing. `nix run .#flash` does it, or see
> [production.md](production.md). The reproducibility claim is about the unsigned
> payload (a seal is signer-specific and not reproducible by a third party).

## Verify a download

Grab the images you want plus `SHA256SUMS` and the signature —
`SHA256SUMS.sigstore.json`, or `SHA256SUMS.cosign.bundle` on releases up to
v0.4.10. Same bytes either way; substitute the name you actually downloaded, and
the release's tag for `<tag>`.

```sh
# 1. the checksums file is authentic (keyless cosign — needs cosign >= 2.0)
#    The signer is the *reusable* build workflow (release-build.yml), not the
#    thin release.yml caller: a workflow_call job's OIDC identity is its own
#    job_workflow_ref, so that is what the Fulcio cert's SAN carries. The ref
#    flag pins the release's own tag; any repository can call the workflow, so
#    the last flag pins the repository of the run.
cosign verify-blob \
  --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/IsayIsee/RS-Key/\.github/workflows/release-build\.yml@refs/tags/v.*$' \
  --certificate-github-workflow-ref refs/tags/<tag> \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  --certificate-github-workflow-repository IsayIsee/RS-Key \
  SHA256SUMS

# 2. the images match the (now-trusted) checksums
sha256sum -c SHA256SUMS
```

Both must pass. Step 1 proves `SHA256SUMS` was produced by this repo's release
workflow; step 2 ties each `.uf2` (and the SBOM) to it.

`rsk flash` runs these checks and flashes only when they pass. Keep
`SHA256SUMS` and `SHA256SUMS.sigstore.json` in the folder with the image, put
the board in BOOTSEL, and:

```sh
rsk flash rs-key-<tag>-display-keys.uf2    # --dry-run checks and writes nothing
```

It also runs `gh attestation verify`, pinned to the release's own tag, when the
GitHub CLI is installed, and says so when it is not
([supply-chain.md](supply-chain.md#3-build-provenance-github-attestation), step 3).

## Verify the build is reproducible

The images are bit-for-bit reproducible per platform, per `flake.lock`, so you can
rebuild them yourself and compare (no need to trust the published binary):

```sh
git checkout <tag>
nix build .#firmware-display-keys             # this fork's flavors: also -strong-pin, -always-uv
sha256sum result/firmware-display-keys.uf2    # compare against SHA256SUMS for rs-key-<tag>-display-keys.uf2
nix build .#firmware-display-lcd2             # the 2" touch display flavor; also
                                              # -strong-pin and -always-uv
sha256sum result/firmware-display-lcd2.uf2    # …for rs-key-<tag>-display-lcd2.uf2
```

A match on Linux reproduces the CI-built artifact exactly. (Cross-platform
identity, macOS vs Linux, is not guaranteed; the canonical bytes are the
Linux ones the workflow publishes.)
