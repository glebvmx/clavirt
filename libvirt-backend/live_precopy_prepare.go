//go:build linux

package libvirtbackend

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"
)

func serveLivePrecopyPreparation(r coldWorkerRequest, out io.Writer) error {
	if (r.Method != "live-precopy-prepare" && r.Method != "live-precopy-source-job" && r.Method != "live-precopy-outcome") || r.LiveProfile == nil || r.LiveProfile.Validate() != nil || r.VM.LibvirtUUID != r.LiveProfile.UUID {
		return fmt.Errorf("live metadata profile unqualified")
	}
	if r.CopyProfile != nil || r.ImportedBackup != nil || r.LocalBackup != nil || r.LocalRestore != nil || r.PolicySource != nil || r.PolicyImported != nil || r.PolicyVerification != nil || r.Recovery != nil || r.RecoveryRetained != nil || r.RecoveryResolution != nil || r.RecoveryDefinitionIntent != nil || r.RestoreIntent != nil || r.RestoreTarget != nil {
		return fmt.Errorf("mixed live metadata and another worker scope")
	}
	f, err := os.Open("/proc/self/exe")
	if err != nil {
		return err
	}
	defer f.Close()
	hash, err := sgLinkExecutableHash(f)
	if err != nil || hash != r.LiveProfile.WorkerSHA256 {
		return fmt.Errorf("live metadata worker ELF differs")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if r.Method != "live-precopy-prepare" {
		if r.LiveBinding == nil || r.LiveDispatch == nil {
			return fmt.Errorf("original live metadata binding required")
		}
		if r.Method == "live-precopy-source-job" {
			active, err := nativeLiveSourceJob(ctx, r.VM, *r.LiveBinding, *r.LiveDispatch, *r.LiveProfile)
			if err != nil {
				return err
			}
			return json.NewEncoder(out).Encode(coldWorkerResponse{Version: 1, OK: true, LiveSourceJob: &active})
		}
		proof, err := nativeLiveOutcome(ctx, r.VM, *r.LiveBinding, *r.LiveDispatch, *r.LiveProfile)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(coldWorkerResponse{Version: 1, OK: true, LiveOutcome: &proof})
	}
	if r.LiveBinding != nil || r.LiveDispatch != nil {
		return fmt.Errorf("new live preparation cannot consume an old binding")
	}
	prepared, err := prepareNativeLivePrecopy(ctx, r.VM, *r.LiveProfile)
	if err != nil {
		return fmt.Errorf("native live metadata refused")
	}
	return json.NewEncoder(out).Encode(coldWorkerResponse{Version: 1, OK: true, LivePreparation: &prepared})
}
