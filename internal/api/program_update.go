package api

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	"niubwaf/internal/background"
	"niubwaf/internal/programupdate"
	"niubwaf/internal/statefile"
)

var updateAttemptPattern = regexp.MustCompile(`^[a-f0-9]{16}$`)

func (job programUpdateJob) unit() string {
	instance := job.Source + "-" + job.Version + "-" + job.Digest
	if job.Attempt != "" {
		instance += "_" + job.Attempt
	}
	return "niubwaf-program-update@" + instance + ".service"
}

// Old templates and polkit rules only support the deterministic release instance.
// Never restart that instance: an in-flight installation owns its rollback state.
func (job *programUpdateJob) prepareUnit(template string, legacyState func(string) (string, error)) error {
	if strings.Contains(template, "# Instance format: release_attempt") {
		var nonce [8]byte
		rand.Read(nonce[:])
		job.Attempt = hex.EncodeToString(nonce[:])
		return nil
	}
	state, err := legacyState(job.unit())
	if err == nil && (state == "inactive" || state == "failed") {
		return nil
	}
	if state == "active" {
		return errors.New("旧版升级服务保留了上次执行结果，请使用新版程序重新运行 program-update --setup-console 后再试。")
	}
	return errors.New("升级服务正忙或暂时无法确认状态。")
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
const programUpdateObservationLimit = 23 * time.Minute // installed units allow 22 minutes

func (job programUpdateJob) reportedState(running string) string {
	switch {
	case job.State == "queued":
		return "running"
	case job.State == "succeeded" && job.Version != running:
		if time.Since(job.QueuedAt) < programUpdateObservationLimit {
			return "verifying"
		}
		return "version_mismatch"
	default:
		return job.State
	}
}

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
	Source  string `json:"source,omitempty"`
}

type programUpdateJob struct {
	Source, Version, Digest, Account, State string
	QueuedAt                                time.Time
	Attempt                                 string `json:",omitempty"`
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
	if !programupdate.ValidSource(job.Source) || !programupdate.ValidVersion(job.Version) || !programupdate.ValidDigest(job.Digest) ||
		(job.Attempt != "" && !updateAttemptPattern.MatchString(job.Attempt)) {
		return job, errors.New("invalid persisted program update job")
	}
	if runtime.GOOS == "windows" {
		result, err := os.ReadFile(a.windowsUpdateResult(job))
		if err != nil && time.Since(job.QueuedAt) < programUpdateObservationLimit {
			return job, nil
		}
		job.State = "failed"
		switch string(result) {
		case "succeeded":
			if version == job.Version {
				job.State = "succeeded"
			}
		case "rolled_back", "rollback_failed":
			job.State = string(result)
		}
		return job, a.saveProgramUpdateJob(job, "程序升级结果")
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, "/usr/bin/systemctl", "show",
		"--property=ActiveState,Result,ExecMainCode,ExecMainStatus", "--", job.unit()).Output()
	state := "failed"
	if err == nil {
		state = programUpdateJobState(string(output), job.Version, job.Version)
		if state == "succeeded" && version != job.Version {
			if time.Since(job.QueuedAt) < programUpdateObservationLimit {
				return job, nil
			}
			state = "failed"
		}
	}
	if state == "running" || (err != nil && time.Since(job.QueuedAt) < programUpdateObservationLimit) ||
		(state == "pending" && time.Since(job.QueuedAt) < 45*time.Second) {
		return job, nil
	}
	if state == "pending" {
		state = "failed"
	}
	job.State = state
	return job, a.saveProgramUpdateJob(job, "程序升级结果")
}

func (a *API) windowsUpdateResult(job programUpdateJob) string {
	return filepath.Join(a.DataDir, fmt.Sprintf(".windows-update-%d.result", job.QueuedAt.UnixNano()))
}

func (a *API) RunProgramUpdateAudit(ctx context.Context, version string) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		if runtime.GOOS != "linux" && a.StartWindowsUpdate == nil {
			return
		}
		ticker := time.NewTicker(5 * time.Second)
		t := background.Open(ctx, "program.update-audit")
		defer t.Close()
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				job, err := a.programUpdateJob()
				if err == nil && job.State != "queued" {
					t.WaitForWork()
					continue
				}
				t.Begin()
				if err != nil {
					t.End(ctx, err)
					continue
				}
				lock, err := a.programUpdateLock()
				if err != nil {
					t.End(ctx, err)
					continue
				}
				job, err = a.programUpdateJob()
				if err == nil {
					job, err = a.reconcileProgramUpdate(ctx, version, job)
				}
				lock.Close()
				if err == nil && job.State == "failed" {
					err = errors.New("程序升级失败")
				}
				t.End(ctx, err)
				if err != nil {
					log.Printf("记录程序升级结果失败: %v", err)
				}
			}
		}
	}()
	return done
}

func (a *API) ProgramUpdateHandler(version string, hotUpgrade bool, embeddedKey string, hotUpgradeStatus func(context.Context) HotUpgradeStatus) http.Handler {
	const key = "/etc/niubwaf/program-update.pub"
	const service = "/etc/systemd/system/niubwaf-program-update@.service"
	const dispatchTimer = "niubwaf-program-update-dispatch.timer"
	const dispatchTimerPath = "/etc/systemd/system/" + dispatchTimer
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
			Current            string               `json:"current"`
			CanCheck           bool                 `json:"can_check"`
			CanInstall         bool                 `json:"can_install"`
			RestartRequired    bool                 `json:"restart_required,omitempty"`
			Reason             string               `json:"reason,omitempty"`
			LastResult         *programUpdateResult `json:"last_result,omitempty"`
			Pending            *programUpdateResult `json:"pending,omitempty"`
			ObservationSeconds int                  `json:"observation_seconds"`
			HotUpgrade         *HotUpgradeStatus    `json:"hot_upgrade,omitempty"`
		}{Current: version, ObservationSeconds: int(programUpdateObservationLimit / time.Second)}
		windows := runtime.GOOS == "windows" && runtime.GOARCH == "amd64"
		useDispatch := false
		status.RestartRequired = windows
		keyPath := key
		if windows {
			keyPath = ""
		}
		public, keyErr := programupdate.ConsoleKey(keyPath, embeddedKey)
		switch {
		case !windows && (runtime.GOOS != "linux" || runtime.GOARCH != "amd64"):
			status.Reason = "程序更新支持 Linux 和 Windows 的 amd64 正式版。"
		case errors.Is(keyErr, programupdate.ErrBuildKey):
			status.Reason = "当前程序未内置有效的发版验签公钥。请手动安装内置官方验签公钥的正式签名版后再检查更新。"
		case keyErr != nil:
			status.Reason = "服务器验签公钥缺失、不可读或与程序不匹配。请使用当前正式版重新运行 program-update --setup-console。"
		case windows:
			status.CanCheck = true
			status.CanInstall = a.StartWindowsUpdate != nil
			if !status.CanInstall {
				status.Reason = "当前以 Windows 控制台进程运行。请用 service install 注册 NiuB WAF 原生服务，再用 service start 启动服务后安装更新。"
			}
		default:
			status.CanCheck = true
			if !hotUpgrade {
				status.Reason = "服务尚未启用热升级。"
			} else if _, err := os.Stat(service); err != nil {
				status.Reason = "服务器尚未启用管理台升级权限。"
			} else if _, err := os.Stat(dispatchTimerPath); err == nil {
				ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
				useDispatch = exec.CommandContext(ctx, "/usr/bin/systemctl", "is-active", "--quiet", dispatchTimer).Run() == nil
				cancel()
				status.CanInstall = useDispatch
				if !useDispatch {
					status.Reason = "后台升级任务分发服务未启动，请检查 systemd 定时器。"
				}
			} else if !errors.Is(err, os.ErrNotExist) {
				status.Reason = "无法读取后台升级任务分发配置。"
			} else {
				status.CanInstall = true
			}
		}
		if r.Method == http.MethodGet {
			source, target := r.URL.Query().Get("source"), r.URL.Query().Get("version")
			overview := source == "" && target == ""
			if !overview && (!programupdate.ValidSource(source) || !programupdate.ValidVersion(target)) {
				fail(http.StatusBadRequest, "无效的更新任务")
				return
			}
			job, err := a.programUpdateJob()
			if err != nil {
				fail(http.StatusServiceUnavailable, "暂时无法读取程序更新任务。")
				return
			}
			if overview {
				upgrade := HotUpgradeStatus{State: "disabled"}
				if hotUpgradeStatus != nil {
					upgrade = hotUpgradeStatus(r.Context())
				}
				status.HotUpgrade = &upgrade
				if upgrade.AtLimit() && status.CanInstall {
					status.CanInstall = false
					status.Reason = hotUpgradeLimitReason
				}
				state := job.reportedState(version)
				switch state {
				case "running", "verifying":
					status.Pending = &programUpdateResult{Source: job.Source, Version: job.Version, State: state}
				case "succeeded", "failed", "rolled_back", "rollback_failed", "version_mismatch":
					status.LastResult = &programUpdateResult{Version: job.Version, State: state}
				}
				reply(http.StatusOK, status)
				return
			}
			if job.Source != source || job.Version != target {
				fail(http.StatusNotFound, "未找到对应的更新任务。")
				return
			}
			reply(http.StatusOK, map[string]string{"state": job.reportedState(version), "current": version})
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
			if hotUpgradeStatus != nil && hotUpgradeStatus(r.Context()).AtLimit() {
				fail(http.StatusConflict, hotUpgradeLimitReason)
				return
			}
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
			if windows {
				if err := a.saveProgramUpdateJob(job, "提交程序升级"); err != nil {
					fail(http.StatusServiceUnavailable, "无法记录升级请求。")
					return
				}
				if err := a.StartWindowsUpdate(job.Source, job.Version, job.Digest, a.windowsUpdateResult(job)); err != nil {
					log.Printf("无法启动 Windows 升级进程: %v", err)
					job.State = "failed"
					_ = a.saveProgramUpdateJob(job, "程序升级结果")
					fail(http.StatusServiceUnavailable, "无法启动 Windows 升级进程。")
					return
				}
				reply(http.StatusAccepted, map[string]bool{"queued": true})
				return
			}
			template, err := os.ReadFile(service)
			if err != nil {
				fail(http.StatusServiceUnavailable, "无法读取升级服务模板。")
				return
			}
			if err := job.prepareUnit(string(template), func(unit string) (string, error) {
				ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
				defer cancel()
				out, err := exec.CommandContext(ctx, "/usr/bin/systemctl", "show", "-p", "ActiveState", "--value", "--", unit).Output()
				return strings.TrimSpace(string(out)), err
			}); err != nil {
				fail(http.StatusConflict, err.Error())
				return
			}
			if useDispatch && job.Attempt == "" {
				fail(http.StatusConflict, "升级分发需要支持独立任务编号的服务模板，请重新运行 program-update --setup-console。")
				return
			}
			if err := a.saveProgramUpdateJob(job, "提交程序升级"); err != nil {
				fail(http.StatusServiceUnavailable, "无法记录升级请求。")
				return
			}
			if useDispatch {
				// The installed timer starts the persisted attempt; the unprivileged
				// service does not need permission to invoke systemctl start.
				reply(http.StatusAccepted, map[string]bool{"queued": true})
				return
			}
			unit := job.unit()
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
		checkRelease := programupdate.Check
		if windows {
			checkRelease = programupdate.CheckWindows
		}
		release, err := checkRelease(req.Source, public, version)
		if err != nil {
			switch {
			case windows && errors.Is(err, programupdate.ErrReleaseUnavailable):
				fail(http.StatusBadGateway, "所选来源暂无可验证的 Windows x64 网页更新。发布版本需同时提供 windows-amd64-update.json 和对应签名；如仅发布了 ZIP，请按部署文档手动更新。")
			case errors.Is(err, programupdate.ErrReleaseUnavailable):
				fail(http.StatusBadGateway, "所选来源缺少稳定发行版或签名附件。请确认该标签已发布更新清单及其签名后重试。")
			case errors.Is(err, programupdate.ErrReleaseUnverified):
				fail(http.StatusBadGateway, "发行信息未通过验证，升级已阻止。请核对服务器时间，并请发布者检查标签、清单和签名。")
			case errors.Is(err, programupdate.ErrReleaseAccess):
				fail(http.StatusBadGateway, "服务器无法读取所选更新来源。请检查 DNS、HTTPS 出站连接和来源服务状态后重试。")
			default:
				fail(http.StatusServiceUnavailable, "无法开始检查更新，请确认当前程序为正式稳定版本。")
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
