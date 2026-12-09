package main

import (
	"context"
	"log"
	"niubwaf/internal/background"
	"time"

	"niubwaf/internal/proxy"
	"niubwaf/internal/service"
	"niubwaf/internal/store"
)

// Registration and waiting are serialized by the HTTP service owner.
type serviceJoins []func()

func (tasks *serviceJoins) track(done <-chan struct{}) {
	if done != nil {
		*tasks = append(*tasks, func() { <-done })
	}
}

func (tasks serviceJoins) wait() {
	for _, join := range tasks {
		join()
	}
}

func watchSharedSettings(ctx context.Context, st *store.Store, p *proxy.Proxy) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		tick := time.NewTicker(5 * time.Second)
		t := background.Open(ctx, "config.sync")
		defer t.Close()
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				t.Begin()
				changed, err := st.RefreshSharedSettings()
				if err != nil {
					log.Printf("同步进程间配置失败: %v", err)
				} else if changed {
					err = p.ApplyConfig()
				}
				t.End(ctx, err)
			}
		}
	}()
	return done
}

func runMaintenance(ctx context.Context, maintenance service.Maintenance) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		tick := time.NewTicker(6 * time.Hour)
		logs := background.Open(ctx, "maintenance.logs")
		sessions := background.Open(ctx, "maintenance.sessions")
		backup := background.Open(ctx, "maintenance.backup")
		defer logs.Close()
		defer sessions.Close()
		defer backup.Close()
		defer tick.Stop()
		for ctx.Err() == nil {
			logs.Begin()
			err := maintenance.CleanupLogs()
			logs.End(ctx, err)
			if err != nil {
				log.Printf("清理历史日志失败: %v", err)
			}
			sessions.Begin()
			err = maintenance.PurgeSessions()
			sessions.End(ctx, err)
			if err != nil {
				log.Printf("清理过期控制台会话失败: %v", err)
			}
			backup.Begin()
			name, err := maintenance.Backup()
			backup.End(ctx, err)
			if err != nil {
				log.Printf("数据库自动备份失败: %v", err)
			} else {
				log.Printf("数据库自动备份完成: backups/%s", name)
			}
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	}()
	return done
}
