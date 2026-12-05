package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"niubwaf/internal/programupdate"
	"niubwaf/internal/statefile"
)

func programUpdateUnit(source, version, digest string) string {
	return "niubwaf-program-update@" + source + "-" + version + "-" + digest + ".service"
}

func programUpdateJobState(properties, running, target string) string {
	values := make(map[string]string)
	for _, line := range strings.Split(properties, "\n") {
		key, value, ok := strings.Cut(line, "=")
		if ok {
			values[key] = value
		}
	}

	switch values["ActiveState"] {
	case "activating", "reloading", "deactivating":
		return "running"
	case "active":
		if values["Result"] == "success" && values["ExecMainCode"] == "1" && values["ExecMainStatus"] == "0" && running == target {
			return "succeeded"
		}
		return "failed"
	case "failed":
		if values["ExecMainCode"] == "1" {
			switch values["ExecMainStatus"] {
			case "20":
				return "rolled_back"
			case "21":
				return "rollback_failed"
			}
		}
		return "failed"
	default:
		return "pending"
	}
}

const programUpdateJobSetting = "program_update_internal_job"
const programUpdateFloorSetting = "program_update_internal_floor"

func (a *API) rememberProgramUpdate(release programupdate.AvailableRelease) error {
	lock, err := a.programUpdateLock()
	if err != nil {
		return err
	}
	defer lock.Close()
	next := programupdate.ReleaseFloor{Sequence: release.Sequence, Version: release.Version, Digest: release.Digest}
	var raw string
	err = a.Store.DB.QueryRow("SELECT value FROM settings WHERE key=?", programUpdateFloorSetting).Scan(&raw)
	if err == nil {
		var previous programupdate.ReleaseFloor
		if json.Unmarshal([]byte(raw), &previous) != nil || !previous.Accepts(next) {
			return errors.New("older or conflicting signed release")
		}
		if previous.Sequence == next.Sequence {
			return nil
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	body, err := json.Marshal(next)
	if err != nil {
		return err
	}
	return a.Store.SetSetting(programUpdateFloorSetting, string(body))
}

type programUpdateResult struct {
	Version string `json:"version"`
	State   string `json:"state"`
}

type programUpdateJob struct {
	Source, Version, Digest, Account, State string
	QueuedAt                                time.Time
}

func (a *API) programUpdateLock() (*os.File, error) {
	lock, err := os.OpenFile(filepath.Join(a.DataDir, ".program-update-console.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	locked, err := statefile.TryExclusiveLock(lock)
	if err != nil || !locked {
		lock.Close()
		if err != nil {
			return nil, err
		}
		return nil, errors.New("an update operation is already in progress")
	}
	return lock, nil
}

func (a *API) programUpdateJob() (programUpdateJob, error) {
	var job programUpdateJob
	var raw string
	err := a.Store.DB.QueryRow("SELECT value FROM settings WHERE key=?", programUpdateJobSetting).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return job, nil
	}
	if err != nil {
		return job, err
	}
	err = json.Unmarshal([]byte(raw), &job)
	return job, err
}

func (a *API) saveProgramUpdateJob(job programUpdateJob, action string) error {
	body, err := json.Marshal(job)
	if err != nil {
		return err
	}
	return a.Store.SetSettingsWithAudit(map[string]string{programUpdateJobSetting: string(body)},
		job.Account, action, job.Source+" "+job.Version+" "+job.State)
}

func (a *API) reconcileProgramUpdate(ctx context.Context, version string, job programUpdateJob) (programUpdateJob, error) {
	if job.State != "queued" {
		return job, nil
	}
	if !programupdate.ValidSource(job.Source) || !programupdate.ValidVersion(job.Version) || !programupdate.ValidDigest(job.Digest) {
		return job, errors.New("invalid persisted program update job")
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, "/usr/bin/systemctl", "show",
		"--property=ActiveState,Result,ExecMainCode,ExecMainStatus", "--", programUpdateUnit(job.Source, job.Version, job.Digest)).Output()
	state := "failed"
	if err == nil {
		state = programUpdateJobState(string(output), job.Version, job.Version)
		if state == "succeeded" && version != job.Version {
			if time.Since(job.QueuedAt) < 17*time.Minute {
				return job, nil
			}
			state = "failed"
		}
	}
	if state == "running" || (err != nil && time.Since(job.QueuedAt) < 17*time.Minute) ||
		(state == "pending" && time.Since(job.QueuedAt) < 45*time.Second) {
		return job, nil
	}
	if state == "pending" {
		state = "failed"
	}
	job.State = state
	return job, a.saveProgramUpdateJob(job, "程序升级结果")
}

func (a *API) RunProgramUpdateAudit(ctx context.Context, version string) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		if runtime.GOOS != "linux" {
			return
		}
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				job, err := a.programUpdateJob()
				if err != nil || job.State != "queued" {
					continue
				}
				lock, err := a.programUpdateLock()
				if err != nil {
					continue
				}
				job, err = a.programUpdateJob()
				if err == nil {
					_, err = a.reconcileProgramUpdate(ctx, version, job)
				}
				lock.Close()
				if err != nil {
					log.Printf("记录程序升级结果失败: %v", err)
				}
			}
		}
	}()
	return done
}

func (a *API) ProgramUpdateHandler(version string, hotUpgrade bool) http.Handler {
	const key = "/etc/niubwaf/program-update.pub"
	const service = "/etc/systemd/system/niubwaf-program-update@.service"
	var check sync.Mutex
	verified := make(map[string]programupdate.AvailableRelease, 2)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		reply := func(code int, value any) {
			w.WriteHeader(code)
			_ = json.NewEncoder(w).Encode(value)
		}
		fail := func(code int, message string) { reply(code, map[string]string{"error": message}) }
		status := struct {
			Current    string               `json:"current"`
			CanCheck   bool                 `json:"can_check"`
			CanInstall bool                 `json:"can_install"`
			Reason     string               `json:"reason,omitempty"`
			LastResult *programUpdateResult `json:"last_result,omitempty"`
		}{Current: version}
		switch {
		case runtime.GOOS != "linux" || runtime.GOARCH != "amd64":
			status.Reason = "程序更新目前支持 Linux amd64。"
		case programupdate.CheckKey(key) != nil:
			status.Reason = "服务器尚未配置有效的发版验签公钥。"
		default:
			status.CanCheck = true
			if !hotUpgrade {
				status.Reason = "服务尚未启用热升级。"
			} else if _, err := os.Stat(service); err != nil {
				status.Reason = "服务器尚未启用管理台升级权限。"
			} else {
				status.CanInstall = true
			}
		}
		if r.Method == http.MethodGet {
			source, target := r.URL.Query().Get("source"), r.URL.Query().Get("version")
			if source == "" && target == "" {
				if job, err := a.programUpdateJob(); err == nil && job.State == "succeeded" && job.Version == version {
					status.LastResult = &programUpdateResult{Version: job.Version, State: job.State}
				}
				reply(http.StatusOK, status)
				return
			}
			if !programupdate.ValidSource(source) || !programupdate.ValidVersion(target) {
				fail(http.StatusBadRequest, "无效的更新任务")
				return
			}
			job, err := a.programUpdateJob()
			if err != nil {
				fail(http.StatusServiceUnavailable, "暂时无法读取程序更新任务。")
				return
			}
			if job.Source != source || job.Version != target {
				fail(http.StatusNotFound, "未找到对应的更新任务。")
				return
			}
			state := job.State
			if state == "queued" {
				state = "running"
			}
			reply(http.StatusOK, map[string]string{"state": state, "current": version})
			return
		}
		var req struct {
			Source  string `json:"source"`
			Version string `json:"version,omitempty"`
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&req); err != nil || decoder.Decode(new(any)) != io.EOF ||
			!programupdate.ValidSource(req.Source) || (req.Version != "" && !programupdate.IsNewer(req.Version, version)) {
			fail(http.StatusBadRequest, "无效的更新来源或目标版本")
			return
		}
		if !status.CanCheck || (req.Version != "" && !status.CanInstall) {
			fail(http.StatusServiceUnavailable, status.Reason)
			return
		}
		if req.Version != "" {
			if !check.TryLock() {
				fail(http.StatusTooManyRequests, "正在检查程序更新，请稍后重试。")
				return
			}
			release := verified[req.Source]
			check.Unlock()
			if release.Version != req.Version || !release.CanApply || !release.ExpiresAt.After(time.Now()) {
				fail(http.StatusConflict, "请重新检查并确认已验签的版本。")
				return
			}
			lock, err := a.programUpdateLock()
			if err != nil {
				fail(http.StatusConflict, "已有更新请求正在处理。")
				return
			}
			defer lock.Close()
			var raw string
			err = a.Store.DB.QueryRow("SELECT value FROM settings WHERE key=?", programUpdateFloorSetting).Scan(&raw)
			var floor programupdate.ReleaseFloor
			if err != nil || json.Unmarshal([]byte(raw), &floor) != nil ||
				!floor.Accepts(programupdate.ReleaseFloor{Sequence: release.Sequence, Version: release.Version, Digest: release.Digest}) {
				fail(http.StatusConflict, "检测到更新来源已变化，请重新检查。")
				return
			}
			job, err := a.programUpdateJob()
			if err != nil || job.State == "queued" {
				fail(http.StatusConflict, "已有更新任务正在执行。")
				return
			}
			job = programUpdateJob{Source: req.Source, Version: req.Version, Digest: release.Digest,
				Account: consoleUser(r).Username, State: "queued", QueuedAt: time.Now()}
			if err := a.saveProgramUpdateJob(job, "提交程序升级"); err != nil {
				fail(http.StatusServiceUnavailable, "无法记录升级请求。")
				return
			}
			unit := programUpdateUnit(job.Source, job.Version, job.Digest)
			ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
			defer cancel()
			if err := exec.CommandContext(ctx, "/usr/bin/systemctl", "--no-ask-password", "--no-block", "start", unit).Run(); err != nil {
				// A timeout can mean systemd accepted the request before the client exited.
				// Leave it queued for reconciliation rather than allowing another submission.
				fail(http.StatusServiceUnavailable, "升级任务尚未确认启动，请稍后查看。")
				return
			}
			reply(http.StatusAccepted, map[string]bool{"queued": true})
			return
		}
		if !check.TryLock() {
			fail(http.StatusTooManyRequests, "正在检查程序更新，请稍后重试。")
			return
		}
		defer check.Unlock()
		delete(verified, req.Source)
		release, err := programupdate.Check(req.Source, key, version)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				fail(http.StatusServiceUnavailable, "服务器尚未配置发版验签公钥。")
			} else {
				fail(http.StatusBadGateway, "无法验证所选来源的正式发行版，请检查发行附件或稍后重试。")
			}
			return
		}
		if release.Version != "" {
			if err := a.rememberProgramUpdate(release); err != nil {
				fail(http.StatusConflict, "此发布早于已验证版本、摘要冲突或更新状态暂时不可用。")
				return
			}
		}
		verified[req.Source] = release
		reply(http.StatusOK, release)
	})
}
