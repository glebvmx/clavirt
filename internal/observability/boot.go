package observability

import "fmt"

// ResolveBootService returns DefaultService when path is empty; otherwise loads opt-in file.
func ResolveBootService(obsConfigPath string) (*Service, error) {
	if obsConfigPath == "" {
		return DefaultService(), nil
	}
	svc, err := LoadServiceFromFile(obsConfigPath)
	if err != nil {
		return nil, err
	}
	if svc == nil {
		return nil, fmt.Errorf("obs config path set but service is nil")
	}
	return svc, nil
}
