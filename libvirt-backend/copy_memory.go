package libvirtbackend

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// Only the local copy worker uses this Linux estimate, which includes reclaimable
// cache without counting swap. openLocalBackupReader pins qemu:///system and the
// physical host UUID before nativeCopyNode is constructed. Missing/invalid data
// refuses admission; this never falls back to an unbounded capacity assumption.
func localCopyAvailableMemory() (uint64, error) {
	raw, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, err
	}
	return parseCopyAvailableMemory(string(raw))
}
func parseCopyAvailableMemory(raw string) (uint64, error) {
	invalid := fmt.Errorf("local copy available memory unknown")
	if len(raw) > 64<<10 {
		return 0, invalid
	}
	values := map[string]uint64{}
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "MemTotal:" && fields[0] != "MemAvailable:" {
			continue
		}
		if len(fields) != 3 || fields[2] != "kB" {
			return 0, invalid
		}
		if _, exists := values[fields[0]]; exists {
			return 0, invalid
		}
		value, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil || value == 0 || value > ^uint64(0)/1024 {
			return 0, invalid
		}
		values[fields[0]] = value
	}
	if len(values) != 2 || values["MemAvailable:"] > values["MemTotal:"] {
		return 0, invalid
	}
	return values["MemAvailable:"] * 1024, nil
}
