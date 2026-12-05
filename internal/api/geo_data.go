package api

import (
	"errors"
	"log"
	"net/http"

	"niubwaf/internal/geodata"
)

func (a *API) updateGeoData(w http.ResponseWriter, r *http.Request, install bool) {
	if a.Inspector == nil || a.GeoDiscover == nil || a.GeoInstall == nil {
		writeErr(w, http.StatusServiceUnavailable, "地域库更新尚未就绪")
		return
	}
	var err error
	if install {
		var input geodata.Selection
		if !decodeJSON(w, r, &input, jsonBodyLimit) {
			return
		}
		var installed geodata.Selection
		installed, err = a.GeoInstall(r.Context(), input)
		if installed.Version != "" {
			a.audit(r, "热更新 IP 离线库", "DB-IP Lite "+installed.Version)
		}
		if installed.XDBVersion != "" {
			a.audit(r, "热更新 IP 离线库", "ip2region "+installed.XDBVersion)
		}
	} else {
		err = a.GeoDiscover(r.Context())
	}
	switch {
	case err == nil:
		writeJSON(w, a.Inspector.Snapshot())
	case errors.Is(err, geodata.ErrBusy), errors.Is(err, geodata.ErrReleaseChanged):
		writeErr(w, http.StatusConflict, err.Error())
	case errors.Is(err, geodata.ErrUntrustedUpdate):
		writeErr(w, http.StatusServiceUnavailable, geodata.ErrUntrustedUpdate.Error())
	default:
		log.Printf("地域库操作失败: %v", err)
		writeErr(w, http.StatusBadGateway, "地域库操作失败，请查看运行巡检中的更新状态")
	}
}
