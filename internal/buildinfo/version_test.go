package buildinfo

import "testing"

func TestChannels(t *testing.T) {
	original := version
	defer func() { version = original }()
	for name, want := range map[string]string{"dev": "dev", "v0.1.0-rc.12": "rc", "v0.1.0": "stable"} {
		version = name
		if info := Current(); info["version"] != name || info["channel"] != want || info["commit"] == "" {
			t.Fatalf("wrong identity %v", info)
		}
	}
}
