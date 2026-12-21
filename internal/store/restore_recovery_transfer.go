package store

func (s *Store) RecoveryUpload(id, path string) (RestoreUploadProgress, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.recoveryTargetLocked(id)
	if err != nil {
		return RestoreUploadProgress{}, err
	}
	return s.restoreUploadLocked(id, r, path)
}
func (s *Store) RecoveryCopyVerified(id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.recoveryTargetLocked(id)
	if err != nil {
		return false, err
	}
	return s.restoreCopyVerifiedLocked(id, r)
}
func (s *Store) BeginRecoveryUpload(id string, p RestoreRecoveryPlan, path string) (bool, error) {
	return s.updateRestoreTransferBound(id, RestoreBinding{}, &p, path, restoreUploadStarted)
}
func (s *Store) RecordRecoveryUploadVerified(id string, p RestoreRecoveryPlan, path string) error {
	_, err := s.updateRestoreTransferBound(id, RestoreBinding{}, &p, path, restoreUploadVerified)
	return err
}
func (s *Store) RecordRecoveryCopyVerified(id string, p RestoreRecoveryPlan) error {
	_, err := s.updateRestoreTransferBound(id, RestoreBinding{}, &p, "", restoreCopyVerified)
	return err
}
