//go:build !linux

package main

import (
	"context"
	"fmt"

	"niubwaf/internal/api"
)

func (*upgradeWorker) hotUpgradeStatus(context.Context) api.HotUpgradeStatus {
	return api.HotUpgradeStatus{State: "disabled"}
}

func startHotUpgrade(enabled bool, _ []string) (*upgradeWorker, bool, error) {
	if enabled {
		return nil, false, fmt.Errorf("当前系统不支持进程热升级")
	}
	return nil, false, nil
}
