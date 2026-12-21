package provisioner

// Image describes an operator-pinned CAS object, not an upstream attestation.
type Image struct {
	ID           string `json:"id"`
	Digest       string `json:"digest"`
	OS           string `json:"os"`
	Architecture string `json:"architecture"`
	Format       string `json:"format"`
	SeedProfile  string `json:"seed_profile"`
	Provenance   string `json:"provenance"`
	Availability string `json:"availability"`
}

func Images() []Image {
	return []Image{}
}

var knownBaseDigests = func() map[string]string {
	m := map[string]string{}
	for _, image := range Images() {
		m[image.ID] = image.Digest[len("sha256:"):]
	}
	return m
}()
