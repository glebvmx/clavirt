package store

import (
	"context"
	"database/sql"
	"errors"
	"math"
	"strconv"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
)

type BackupPolicyJournalMetrics struct {
	ByStatus                  map[domain.OpStatus]int64
	OldestUnresolvedCreatedAt float64 // zero only when no unresolved rows exist
}

// One aggregate SELECT, fixed output cardinality, no payload/audit/VM/file/host
// reads. Context also bounds waiting for the Store writer mutex. Existing older
// metric families retain their own behavior; this is not a Store-wide refactor.
func (s *Store) BackupPolicyMetrics(ctx context.Context) (out BackupPolicyJournalMetrics, err error) {
	if err := ctx.Err(); err != nil {
		return out, err
	}
	if !s.mu.TryLock() {
		tick := time.NewTicker(time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return out, ctx.Err()
			case <-tick.C:
			}
			if s.mu.TryLock() {
				break
			}
		}
	}
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return out, err
	}
	// This driver's busy handler can outlive QueryContext cancellation. Under
	// the Store mutex, scope fail-fast connection settings to this read only;
	// restore BEFORE unlocking. No schema/table or other caller setting changes.
	var oldBusy int
	if err = s.db.QueryRowContext(ctx, `PRAGMA busy_timeout`).Scan(&oldBusy); err != nil {
		return out, err
	}
	if _, err = s.db.ExecContext(ctx, `PRAGMA busy_timeout=0`); err != nil {
		return out, err
	}
	defer func() {
		_, restoreErr := s.db.Exec(`PRAGMA busy_timeout=` + strconv.Itoa(oldBusy))
		if restoreErr != nil {
			out = BackupPolicyJournalMetrics{}
			err = errors.Join(err, restoreErr)
		}
	}()
	rows, err := s.db.QueryContext(ctx, `SELECT status,COUNT(*),MIN(created_at) FROM operations WHERE op_type=? GROUP BY status LIMIT 7`, string(OpBackupPolicySlot))
	if err != nil {
		return out, err
	}
	defer rows.Close()
	out.ByStatus = map[domain.OpStatus]int64{}
	var oldest sql.NullFloat64
	for rows.Next() {
		var status domain.OpStatus
		var count int64
		var created sql.NullFloat64
		if err = rows.Scan(&status, &count, &created); err != nil {
			return BackupPolicyJournalMetrics{}, err
		}
		switch status {
		case domain.OpPending, domain.OpRunning, domain.OpSucceeded, domain.OpFailed, domain.OpBlocked, domain.OpResolved:
		default:
			return BackupPolicyJournalMetrics{}, policySlotErr("unknown policy metrics status")
		}
		if count <= 0 {
			return BackupPolicyJournalMetrics{}, policySlotErr("invalid policy metrics count")
		}
		out.ByStatus[status] = count
		if status == domain.OpPending || status == domain.OpRunning || status == domain.OpBlocked {
			if !created.Valid || math.IsNaN(created.Float64) || math.IsInf(created.Float64, 0) || created.Float64 <= 0 {
				return BackupPolicyJournalMetrics{}, policySlotErr("unknown policy unresolved creation time")
			}
			if !oldest.Valid || created.Float64 < oldest.Float64 {
				oldest = created
			}
		}
	}
	if err = rows.Err(); err != nil {
		return BackupPolicyJournalMetrics{}, err
	}
	if err = ctx.Err(); err != nil {
		return BackupPolicyJournalMetrics{}, err
	}
	if oldest.Valid {
		if oldest.Float64 > float64(time.Now().UnixNano())/1e9 {
			return BackupPolicyJournalMetrics{}, policySlotErr("future unresolved policy creation time")
		}
		out.OldestUnresolvedCreatedAt = oldest.Float64
	}
	return out, nil
}
