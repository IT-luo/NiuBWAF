package api

import (
	"database/sql"
	"errors"
	"net/http"
	"strconv"
	"strings"
)

func (a *API) runtimeVersions(w http.ResponseWriter, r *http.Request) {
	user := consoleUser(r)
	if user.Role != roleAdmin {
		writeErr(w, 403, "需要管理员权限")
		return
	}
	if r.Method == http.MethodGet {
		versions, err := a.Store.RuntimeVersions()
		if err != nil {
			writeErr(w, 500, "读取版本历史失败")
			return
		}
		writeJSON(w, versions)
		return
	}
	raw, ok := strings.CutSuffix(strings.TrimPrefix(r.URL.Path, "/api/runtime-versions/"), "/rollback")
	id, err := strconv.ParseUint(raw, 10, 63)
	if !ok || err != nil || id == 0 {
		writeErr(w, 400, "无效的版本号")
		return
	}
	err = a.Proxy.RollbackRuntime(id, user.Username)
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, 404, "版本不存在或已清理")
		return
	}
	if err != nil {
		writeErr(w, 409, "回滚失败，配置未提交。请检查站点依赖、版本兼容性及数据库状态。")
		return
	}
	writeJSON(w, a.Proxy.ConfigStatus())
}
