// Package version reports the build version, set at link time with
// -ldflags "-X github.com/dwarpal-hq/dwarpal/internal/version.Version=v0.1.0".
package version

// Version is the release version; "dev" for local builds.
var Version = "dev"
