package httpserver

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
	"github.com/glebvmx/clavirt/internal/store"
)

var uiTokenPattern = regexp.MustCompile(`^ui-power-[0-9a-f-]{36}$`)

func (s *APIService) uiIntent(token string) (int, map[string]any) {
	if !uiTokenPattern.MatchString(token) {
		return 400, map[string]any{"error": "Некорректный intent"}
	}
	op, e := s.Ex.Store.GetOperationByClientToken(token)
	if e != nil {
		return 404, map[string]any{"error": "Операция пока не найдена; это не доказательство отсутствия эффекта"}
	}
	out := operationSummary(op)
	out["expected_version"] = op.ExpectedVmVersion
	return 200, map[string]any{"operation": out}
}
func (s *Server) operatorSummary(ctx context.Context, withInterfaces bool) (int, map[string]any) {
	raw, e := s.API.Ex.Store.ListVMs()
	if e != nil {
		return 503, map[string]any{"error": "Inventory недоступен"}
	}
	vms := []any{}
	for _, v := range raw {
		owner, oe := s.API.Ex.Store.ObserveBackupOwner(v.VmID)
		blocked := oe != nil || owner.Fence != nil
		state := s.API.operatorVMState(v)
		consistent := state != "unknown" && state == string(v.State)
		row := map[string]any{"vm_id": v.VmID, "name": v.Name, "state": state, "journal_state": v.State, "state_consistent": consistent, "ip": v.IP, "node_id": v.NodeID, "version": v.Version, "data_protected": v.DataProtected, "memory_mb": v.MemoryMB, "vcpus": v.VCPUs, "blocked": blocked || !consistent, "backup_configured": v.VmID == s.Operator.Config.DemoVMID}
		if withInterfaces && s.OperatorInterfaces != nil && v.LibvirtUUID != "" {
			if ports, err := s.OperatorInterfaces(v); err == nil {
				row["interfaces"] = ports
			}
		}
		vms = append(vms, row)
	}
	backup := map[string]any{"vm_id": s.Operator.Config.DemoVMID, "state": "no_data", "schedule": "02:00 / 14:00 МСК", "next_scheduled_at": nextDemoWindow(s.now()), "retention": "KEEP_ALL"}
	ops, _, err := s.API.Ex.Store.ListOperations(s.Operator.Config.DemoVMID, "", string(store.OpBackupPolicySlot), "", 1)
	if err == nil && len(ops) > 0 {
		backup["operation"] = operationSummary(ops[0])
		nonce := uiRandom()
		sum := sha256.Sum256([]byte(nonce))
		code, p := s.API.HandleContext(ctx, "GET", "/v1/operations/"+url.PathEscape(ops[0].OperationID)+"/backup-policy-observation?nonce="+hex.EncodeToString(sum[:]), nil)
		if code == 200 {
			if o, ok := p["observation"].(store.BackupPolicySlotObservation); ok {
				// Explicit bounded projection; never send owner authority, raw proof, intent or nonce.
				backup["state"] = o.State
				backup["reason"] = o.Reason
				backup["failure_reason"] = o.FailureReason
				backup["completed"] = o.PolicyCompleted
				backup["observed_at"] = o.ObservedAt
				backup["publication"] = o.Publication
			}
		}
	}
	monitoring := s.Operator.monitoring(ctx, s.now())
	return 200, map[string]any{"observed_at": s.now().UTC(), "vms": vms, "backup": backup, "monitoring": monitoring}
}

func (s *APIService) operatorVMState(vm domain.VmRecord) string {
	obs, err := s.Ex.ObservePowerVM(vm)
	if err != nil {
		return "unknown"
	}
	if obs.State == "running" {
		return "active"
	}
	return "stopped"
}
func nextDemoWindow(now time.Time) time.Time {
	loc := time.FixedZone("MSK", 3*60*60)
	n := now.In(loc)
	for _, h := range []int{2, 14} {
		t := time.Date(n.Year(), n.Month(), n.Day(), h, 0, 0, 0, loc)
		if t.After(n) {
			return t
		}
	}
	return time.Date(n.Year(), n.Month(), n.Day()+1, 2, 0, 0, 0, loc)
}
func (u *OperatorUI) monitoring(ctx context.Context, now time.Time) map[string]any {
	out := map[string]any{"state": "unknown", "alerts": []any{}}
	if u.Config.PrometheusURL == "" {
		return out
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var result struct {
		Status string `json:"status"`
		Data   struct {
			Result []struct {
				Value []json.RawMessage `json:"value"`
			} `json:"result"`
		} `json:"data"`
	}
	// A single unambiguous source series is required. Old last-success is not current health.
	query := `clavirt_demo_backup_observer_timestamp_seconds * on(instance,job) (clavirt_demo_backup_observer_valid == 1)`
	if u.jsonRequest(ctx, "GET", u.Config.PrometheusURL+"/api/v1/query?query="+url.QueryEscape(query), "", nil, &result) != nil || result.Status != "success" || len(result.Data.Result) != 1 || len(result.Data.Result[0].Value) != 2 {
		return out
	}
	var stamp string
	if json.Unmarshal(result.Data.Result[0].Value[1], &stamp) != nil {
		return out
	}
	seconds, e := strconv.ParseFloat(stamp, 64)
	if e != nil || math.IsNaN(seconds) || math.IsInf(seconds, 0) || seconds < float64(now.Unix()-180) || seconds > float64(now.Unix()+30) {
		return out
	}
	var rules struct {
		Status string `json:"status"`
		Data   struct {
			Groups []struct {
				Rules []struct {
					Name   string `json:"name"`
					Health string `json:"health"`
					State  string `json:"state"`
					Alerts []struct {
						Labels   map[string]string `json:"labels"`
						ActiveAt string            `json:"activeAt"`
					} `json:"alerts"`
				} `json:"rules"`
			} `json:"groups"`
		} `json:"data"`
	}
	if u.jsonRequest(ctx, "GET", u.Config.PrometheusURL+"/api/v1/rules?type=alert", "", nil, &rules) != nil || rules.Status != "success" {
		return out
	}
	alerts := []any{}
	count := 0
	for _, g := range rules.Data.Groups {
		for _, r := range g.Rules {
			if !strings.HasPrefix(r.Name, "ClavirtDemoBackup") {
				continue
			}
			count++
			if r.Health != "ok" || (r.State != "inactive" && r.State != "pending" && r.State != "firing") {
				return out
			}
			if r.State == "firing" || r.State == "pending" {
				alerts = append(alerts, map[string]any{"name": r.Name, "state": r.State})
			}
		}
	}
	if count != 6 {
		return out
	}
	out["state"] = "healthy"
	if len(alerts) > 0 {
		out["state"] = "attention"
	}
	out["alerts"] = alerts
	out["observed_at"] = now.UTC()
	return out
}

type VMInterface struct {
	MAC       string               `json:"mac"`
	Network   string               `json:"network"`
	Addresses []VMInterfaceAddress `json:"addresses"`
}

type VMInterfaceAddress struct {
	IP     string `json:"ip"`
	Source string `json:"source"`
}

func (s *Server) serveOperatorPages(w http.ResponseWriter, r *http.Request, session uiSession) {
	if r.Method == "GET" && r.URL.Path == "/ui/app.js" {
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		fmt.Fprint(w, operatorJS)
		return
	}
	if r.Method == "GET" && (r.URL.Path == "/ui" || r.URL.Path == "/ui/") {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_ = operatorTemplate.Execute(w, session)
		return
	}
	if r.Method == "GET" && r.URL.Path == "/ui/api/summary" {
		code, p := s.operatorSummary(r.Context(), r.URL.Query().Get("interfaces") == "1")
		writeJSON(w, code, p)
		return
	}
	if r.Method == "GET" && r.URL.Path == "/ui/api/operations" {
		code, p := s.API.operationHistory(r.URL.Query())
		writeJSON(w, code, p)
		return
	}
	parts := splitPath(r.URL.Path)
	if r.Method == "GET" && len(parts) == 5 && parts[0] == "ui" && parts[1] == "api" && parts[2] == "vms" && parts[4] == "interfaces" {
		vm, err := s.API.Ex.Store.GetVM(parts[3])
		if err != nil {
			writeJSON(w, 404, map[string]any{"error": "VM не найдена"})
			return
		}
		if s.OperatorInterfaces != nil && vm.LibvirtUUID != "" {
			interfaces, err := s.OperatorInterfaces(vm)
			if err == nil {
				writeJSON(w, 200, map[string]any{"interfaces": interfaces})
				return
			}
		}
		writeJSON(w, 503, map[string]any{"error": "Сведения об интерфейсах недоступны"})
		return
	}

	if r.Method == "GET" && len(parts) == 4 && parts[0] == "ui" && parts[1] == "api" && parts[2] == "intents" {
		code, p := s.API.uiIntent(parts[3])
		writeJSON(w, code, p)
		return
	}
	if r.Method == "GET" && len(parts) == 4 && parts[0] == "ui" && parts[1] == "api" && parts[2] == "operations" {
		code, p := s.API.operationDetailSummary(parts[3])
		writeJSON(w, code, p)
		return
	}
	if r.Method == "POST" && len(parts) == 5 && parts[0] == "ui" && parts[1] == "api" && parts[2] == "vms" && (parts[4] == "start" || parts[4] == "stop") {
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		var b struct {
			ExpectedVersion int    `json:"expected_version"`
			ClientToken     string `json:"client_token"`
			ConfirmName     string `json:"confirm_name"`
		}
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		if dec.Decode(&b) != nil || dec.Decode(new(any)) != io.EOF || b.ExpectedVersion < 1 || !uiTokenPattern.MatchString(b.ClientToken) {
			writeJSON(w, 400, map[string]any{"error": "Некорректное действие"})
			return
		}
		code, p := s.API.HandleContext(r.Context(), "GET", "/v1/vms/"+url.PathEscape(parts[3]), nil)
		if code != 200 {
			writeJSON(w, code, map[string]any{"error": "VM не найдена"})
			return
		}
		vm, _ := p["vm"].(map[string]any)
		if vm["name"] != b.ConfirmName {
			writeJSON(w, 400, map[string]any{"error": "Имя VM не подтверждено"})
			return
		}
		// Existing durable intents keep their original replay/recovery path.
		// A new UI action cannot silently reconcile out-of-band runtime drift.
		if _, err := s.API.Ex.Store.GetOperationByClientToken(b.ClientToken); err != nil {
			current, err := s.API.Ex.Store.GetVM(parts[3])
			state := s.API.operatorVMState(current)
			if err != nil || state == "unknown" || state != string(current.State) {
				writeJSON(w, 409, map[string]any{"error": "Фактическое состояние VM не подтверждено журналом; требуется сверка", "admission_rejected": true})
				return
			}
		}
		code, p = s.API.HandleContext(r.Context(), "POST", "/v1/vms/"+url.PathEscape(parts[3])+"/"+parts[4], map[string]any{"expected_version": b.ExpectedVersion, "client_token": b.ClientToken})
		opID := ""
		if op, ok := p["operation"].(map[string]any); ok {
			delete(op, "client_token")
			delete(op, "error_message")
			opID, _ = op["operation_id"].(string)
		}
		if code >= 400 {
			// Only a typed OCC rejection with no admitted journal row proves that
			// refreshing the version is safe. Other unknown outcomes retain intent.
			rejected := false
			if detail, ok := p["error"].(map[string]any); ok && code == 409 && detail["code"] == string(domain.CodeOCC) {
				_, lookupErr := s.API.Ex.Store.GetOperationByClientToken(b.ClientToken)
				var missing *policy.Error
				rejected = errors.As(lookupErr, &missing) && missing.Code == domain.CodeNotFound
			}
			p = map[string]any{"error": "Действие отклонено. Обнови состояние VM и проверь журнал операций.", "status": code, "operation_id": opID, "admission_rejected": rejected}
		}
		log.Printf("operator_ui event=power gitlab_user_id=%d vm_id=%q action=%s operation_id=%q status=%d", session.userID, parts[3], parts[4], opID, code)
		writeJSON(w, code, p)
		return
	}
	http.NotFound(w, r)
}
