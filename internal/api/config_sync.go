package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"

	"niubwaf/internal/store"
)

const configSyncWrapperLimit = store.MaxConfigPackageBytes + 64<<10

type configExportRequest struct {
	SourceLabel string `json:"source_label"`
}

type configImportPreviewRequest struct {
	Package store.ConfigPackage `json:"package"`
	Mode    string              `json:"mode"`
}

type configImportApplyRequest struct {
	Package        store.ConfigPackage `json:"package"`
	Mode           string              `json:"mode"`
	PackageSHA256  string              `json:"package_sha256"`
	TargetSHA256   string              `json:"target_sha256"`
	PreviewSHA256  string              `json:"preview_sha256"`
	ConfirmDeletes int                 `json:"confirm_deletes"`
}

type configImportApplyResponse struct {
	OK      bool                      `json:"ok"`
	Preview store.ConfigImportPreview `json:"preview"`
}

// decodeConfigSyncJSON 对嵌套配置包也启用 DisallowUnknownFields。
func decodeConfigSyncJSON(w http.ResponseWriter, r *http.Request, dst any, limit int64) bool {
	contentType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || !strings.EqualFold(contentType, "application/json") {
		writeErr(w, http.StatusUnsupportedMediaType, "Content-Type 必须为 application/json")
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		writeJSONDecodeErr(w, err)
		return false
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			writeErr(w, http.StatusBadRequest, "请求体只能包含一个 JSON 值")
		} else {
			writeJSONDecodeErr(w, err)
		}
		return false
	}
	return true
}

// exportConfig 处理 POST /api/config/export，响应体即 ConfigPackage JSON。
func (a *API) exportConfig(w http.ResponseWriter, r *http.Request) {
	var req configExportRequest
	if !decodeConfigSyncJSON(w, r, &req, 4096) {
		return
	}
	pkg, err := a.Store.ExportConfig(req.SourceLabel)
	if err != nil {
		writeConfigSyncError(w, err)
		return
	}
	a.audit(r, "导出配置包", fmt.Sprintf("sites=%d rules=%d exclusions=%d ips=%d", len(pkg.Payload.Sites), len(pkg.Payload.CustomRules), len(pkg.Payload.Exclusions), len(pkg.Payload.IPLists)))
	w.Header().Set("Content-Disposition", `attachment; filename="niubwaf-config.json"`)
	writeJSON(w, pkg)
}

// previewConfigImport 处理 POST /api/config/import/preview，不修改任何数据。
func (a *API) previewConfigImport(w http.ResponseWriter, r *http.Request) {
	var req configImportPreviewRequest
	if !decodeConfigSyncJSON(w, r, &req, configSyncWrapperLimit) {
		return
	}
	preview, err := a.Store.PreviewConfigImport(&req.Package, req.Mode)
	if err != nil {
		writeConfigSyncError(w, err)
		return
	}
	writeJSON(w, preview)
}

// applyConfigImport 处理 POST /api/config/import/apply，要求带回 preview 的三个摘要。
func (a *API) applyConfigImport(w http.ResponseWriter, r *http.Request) {
	var req configImportApplyRequest
	if !decodeConfigSyncJSON(w, r, &req, configSyncWrapperLimit) {
		return
	}
	apply := a.Store.ApplyConfigImport
	if a.Proxy != nil {
		apply = a.Proxy.ImportRuntime
	}
	preview, err := apply(&req.Package, req.Mode, store.ConfigApplyExpectation{
		PackageSHA256: req.PackageSHA256, TargetSHA256: req.TargetSHA256,
		PreviewSHA256: req.PreviewSHA256, ConfirmDeletes: req.ConfirmDeletes,
	})
	if err != nil {
		writeConfigSyncError(w, err)
		return
	}
	deletes := 0
	for _, stat := range preview.Stats {
		deletes += stat.Delete
	}
	a.audit(r, "应用配置导入", fmt.Sprintf("mode=%s deletes=%d diff=%d", preview.Mode, deletes, len(preview.Diff)))
	if a.Proxy != nil && preview.ReputationChanged {
		a.Proxy.RefreshReputation()
	}
	writeJSON(w, configImportApplyResponse{OK: true, Preview: *preview})
}

func writeSavedConfigConflict(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusConflict)
	writeJSON(w, map[string]any{"saved": true, "applied": false, "error": "配置已保存，但代理未能发布新版本。请勿重复提交，请在运行维护中查看状态并检查服务日志。"})
}

func writeConfigSyncError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrLastAlertRoute):
		writeAlertSubscriptionError(w, err)
	case errors.Is(err, store.ErrRuntimeCandidate):
		writeRuntimeEditError(w, err, "配置同步失败")
	case errors.Is(err, store.ErrConfigConflict):
		writeErr(w, http.StatusConflict, "目标配置已在预览后变化，请重新预览")
	case errors.Is(err, store.ErrConfigDigest):
		writeErr(w, http.StatusBadRequest, "package/target/preview 摘要不匹配，请重新预览")
	case errors.Is(err, store.ErrConfigDeleteConfirm):
		writeErr(w, http.StatusBadRequest, "replace 的 confirm_deletes 必须等于预览删除总数")
	case errors.Is(err, store.ErrConfigInvalid):
		// store 的校验错误只含自然键/字段名，不回显上游 URL、秘密或 conditions 内容。
		writeErr(w, http.StatusBadRequest, err.Error())
	default:
		writeErr(w, http.StatusInternalServerError, "配置同步数据库操作失败")
	}
}
