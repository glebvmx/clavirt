package libvirtbackend

import "fmt"

// IsPersistent is required: an inactive XML request alone does not prove that
// a domain has persistent configuration. Reuse the established inactive flag.
func fetchImportXML(persistent func() (bool, error), dump func(uint) (string, error)) (string, error) {
	ok, err := persistent()
	if err != nil || !ok {
		return "", fmt.Errorf("persistent domain required for import")
	}
	return fetchColdMigrateInactiveXML(dump)
}
