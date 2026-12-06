module github.com/petrhromadka/agent-tag

go 1.26.0

// The release toolchain: scripts/build-release.sh refuses any other Go, and CI (setup-go) reads it
// from here, so that a release is built, and rebuilt by anyone, with one compiler.
toolchain go1.27.4

require golang.org/x/sys v0.50.0

require golang.org/x/term v0.48.0
