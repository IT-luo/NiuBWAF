package api

const hotUpgradeLimitReason = "退役工作进程已达到上限，请等待现有连接排空后刷新并重试。"

// HotUpgradeStatus is returned to authenticated console administrators.
type HotUpgradeStatus struct {
	State         string                  `json:"state"` // disabled, legacy_supervisor, unavailable, or available
	RetiringCount int                     `json:"retiring_count"`
	RetiringLimit int                     `json:"retiring_limit"`
	Retiring      []RetiringUpgradeWorker `json:"retiring,omitempty"`
}

func (s HotUpgradeStatus) AtLimit() bool {
	return s.State == "available" && s.RetiringLimit > 0 && s.RetiringCount >= s.RetiringLimit
}

type RetiringUpgradeWorker struct {
	PID             int    `json:"pid"`
	ElapsedSeconds  int64  `json:"elapsed_seconds"`
	OpenConnections *int64 `json:"open_connections,omitempty"`
}
