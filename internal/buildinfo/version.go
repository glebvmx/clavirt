// Package buildinfo reports the identity embedded in each release binary.
package buildinfo

import "strings"

// The release recipe sets these at link time. Local builds never claim a release.
var (
	version = "dev"
	build   = "0"
	commit  = "unknown"
)

func Current() map[string]any {
	channel := "stable"
	if version == "dev" {
		channel = "dev"
	} else if strings.Contains(version, "-rc.") {
		channel = "rc"
	}
	return map[string]any{
		"version": version, "channel": channel, "build": build, "commit": commit,
		"updates": "https://github.com/glebvmx/clavirt/releases",
	}
}
