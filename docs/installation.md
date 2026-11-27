# Installation and distribution target

This page describes the intended installation contract. There is no application source or release binary in the documentation-only repository yet.

## Supported target

- Primary: Ubuntu 24.04 LTS amd64
- Secondary after validation: current supported Kali Linux amd64
- Best effort after validation: Linux arm64

The project pins a supported stable Go toolchain in `go.mod` and CI once implementation begins.

## Planned developer build

```text
go build -trimpath -o build/ctfkited ./cmd/ctfkited
go test ./...
./build/ctfkited doctor
```

The base binary must work without Python. Optional native tools enable richer category-specific analysis. V2 Python backends are installed into isolated locked virtual environments.

## Planned Make targets

`make build`, `test`, `test-race`, `lint`, `doctor`, `install`, and `clean`. `clean` removes only known build outputs, never user sessions or XDG data.

## Distribution

Release artifacts should include checksummed Linux amd64 binaries, license/notices, configuration examples, and an SBOM where practical. Build metadata records Go version and commit. Precompiled support is claimed only for platforms tested in release CI.

System dependency setup remains optional, reviewable, and distribution-native as specified in [Dependency management](dependency-management.md).
