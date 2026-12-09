package proxy

import (
	"context"
	"errors"
	"fmt"
	"log"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"niubwaf/internal/store"
)

const (
	shieldQueueLimit      = 128
	shieldDeliveryWorkers = 8
	shieldAlertMaxAge     = 5 * time.Minute
)

type shieldAlert struct {
	siteID int64
	domain string
	ruleID int64
	queued time.Time
}

func alertRoutingEvent(event string) string {
	switch event {
	case "monitor.certificate_expiry", store.AlertCertificateExpiry:
		return store.AlertCertificateExpiry
	case store.AlertAttackSpike, store.AlertAutoShield:
		return event
	default:
		return ""
	}
}

func matchingAlertChannels(subs []store.AlertSubscription, event string, sites []int64) map[string][]int64 {
	selected := make(map[string][]int64)
	for _, sub := range subs {
		if !sub.Enabled || sub.Event != event || (sub.SiteID != 0 && !slices.Contains(sites, sub.SiteID)) {
			continue
		}
		for _, channel := range sub.Channels {
			if sub.SiteID == 0 {
				selected[channel] = append(selected[channel], sites...)
			} else {
				selected[channel] = append(selected[channel], sub.SiteID)
			}
		}
	}
	for channel, matched := range selected {
		slices.Sort(matched)
		if len(matched) > 0 && matched[0] == 0 {
			matched = matched[1:]
		}
		selected[channel] = slices.Compact(matched)
	}
	return selected
}

func (p *Proxy) certificateAlertSites(ctx context.Context, fields map[string]any) ([]int64, error) {
	key, _ := fields["key"].(string)
	if raw, ok := strings.CutPrefix(key, "cert:managed:"); ok {
		if id, err := strconv.ParseInt(raw, 10, 64); err == nil && id > 0 {
			return p.Store.ManagedCertificateAlertSites(ctx, id)
		}
	}
	if raw, ok := strings.CutPrefix(key, "cert:site:"); ok {
		if id, err := strconv.ParseInt(raw, 10, 64); err == nil && id > 0 {
			return []int64{id}, nil
		}
	}
	if id, _ := fields["site_id"].(int64); id > 0 {
		return []int64{id}, nil
	}
	return nil, nil
}

func (p *Proxy) subscribedAttackSpikes(ctx context.Context, subs []store.AlertSubscription, counts map[int64]int, window, threshold, cooldown int, outstanding map[int64]bool) []attackSpikeAlert {
	domains := make(map[int64]string)
	p.mu.RLock()
	for _, site := range p.sites {
		if site.Enabled && !outstanding[site.ID] && counts[site.ID] >= threshold {
			domains[site.ID] = site.Domain
		}
	}
	p.mu.RUnlock()
	ids := make([]int64, 0, len(domains))
	for id := range domains {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	p.alertMu.Lock()
	for siteID, last := range p.lastSiteSpike {
		if time.Since(last) > 24*time.Hour {
			delete(p.lastSiteSpike, siteID)
		}
	}
	slices.SortStableFunc(ids, func(a, b int64) int { return p.lastSiteSpike[a].Compare(p.lastSiteSpike[b]) })
	p.alertMu.Unlock()

	var notices []attackSpikeAlert
	for _, id := range ids {
		if ctx.Err() != nil || p.Store.AlertRoutingMode() != store.AlertSubscriptionsMode || p.Store.GetSetting("alert_enabled") != "on" {
			break
		}
		channels := matchingAlertChannels(subs, store.AlertAttackSpike, []int64{id})
		if len(channels) == 0 || !p.siteSpikeDue(id, time.Duration(cooldown)*time.Second) {
			continue
		}
		msg := fmt.Sprintf("NiuB WAF 告警：站点 %s 在 %d 秒内检测到 %d 次攻击事件，已达到阈值 %d。", domains[id], window, counts[id], threshold)
		notices = append(notices, attackSpikeAlert{siteID: id, domain: domains[id], message: msg, count: counts[id], window: window, threshold: threshold})
	}
	return notices
}

func (p *Proxy) siteSpikeDue(id int64, cooldown time.Duration) bool {
	p.alertMu.Lock()
	defer p.alertMu.Unlock()
	return p.siteSpikeDueAt(id, time.Now(), cooldown)
}

// The caller holds alertMu.
func (p *Proxy) siteSpikeDueAt(id int64, now time.Time, cooldown time.Duration) bool {
	return now.Sub(p.lastSiteSpike[id]) >= cooldown && now.Sub(p.lastAlert) >= cooldown
}

// RefreshShieldAlertRoutes publishes subscription eligibility for the request path.
func (p *Proxy) RefreshShieldAlertRoutes() {
	p.shieldRoutesMu.Lock()
	defer p.shieldRoutesMu.Unlock()
	subs, err := p.Store.ListAlertSubscriptions()
	if err != nil {
		log.Printf("读取自动加盾告警订阅失败: %v", err)
		return
	}
	sites := make(map[int64]bool)
	for _, sub := range subs {
		if sub.Enabled && sub.Event == store.AlertAutoShield && len(sub.Channels) != 0 {
			sites[sub.SiteID] = true
		}
	}
	p.alertMu.Lock()
	p.shieldAlertSites = sites
	p.alertMu.Unlock()
}

// The request path coalesces activation per site. Network work stays on the alert loop.
func (p *Proxy) queueShieldAlert(siteID int64, domain string, ruleID int64) {
	if p.Store.AlertRoutingMode() != store.AlertSubscriptionsMode || p.Store.GetSetting("alert_enabled") != "on" {
		return
	}
	now := time.Now()
	cooldown := time.Duration(repSettingInt(p.Store, "alert_cooldown", 300, 10, 86400)) * time.Second
	p.alertMu.Lock()
	defer p.alertMu.Unlock()
	if (!p.shieldAlertSites[0] && !p.shieldAlertSites[siteID]) || now.Sub(p.lastShield[siteID]) < cooldown {
		return
	}
	if _, queued := p.shieldAlerts[siteID]; queued {
		return
	}
	if len(p.shieldAlerts) >= shieldQueueLimit {
		p.shieldAlertDropped++
		return
	}
	if p.shieldAlerts == nil {
		p.shieldAlerts = make(map[int64]shieldAlert)
	}
	p.shieldAlerts[siteID] = shieldAlert{siteID: siteID, domain: domain, ruleID: ruleID, queued: now}
}

func (p *Proxy) checkShieldAlerts(ctx context.Context) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	p.RefreshShieldAlertRoutes()
	enabled := p.Store.AlertRoutingMode() == store.AlertSubscriptionsMode && p.Store.GetSetting("alert_enabled") == "on"
	cooldown := time.Duration(repSettingInt(p.Store, "alert_cooldown", 300, 10, 86400)) * time.Second
	now := time.Now()
	p.alertMu.Lock()
	dropped := p.shieldAlertDropped
	p.shieldAlertDropped = 0
	for id, last := range p.lastShield {
		if now.Sub(last) > 24*time.Hour {
			delete(p.lastShield, id)
		}
	}
	pending := make([]shieldAlert, 0, len(p.shieldAlerts))
	for id, item := range p.shieldAlerts {
		if enabled && now.Sub(p.lastShield[id]) >= cooldown && now.Sub(item.queued) <= shieldAlertMaxAge &&
			(p.shieldAlertSites[0] || p.shieldAlertSites[id]) {
			pending = append(pending, item)
		}
	}
	clear(p.shieldAlerts)
	p.alertMu.Unlock()
	if dropped > 0 {
		log.Printf("自动加盾告警队列已满，丢弃 %d 次告警", dropped)
	}
	slices.SortFunc(pending, func(a, b shieldAlert) int { return a.queued.Compare(b.queued) })
	failures := make([]error, len(pending))
	jobs := make(chan int, len(pending))
	for i := range pending {
		jobs <- i
	}
	close(jobs)
	var deliveries sync.WaitGroup
	for range min(shieldDeliveryWorkers, len(pending)) {
		deliveries.Go(func() {
			for i := range jobs {
				if ctx.Err() != nil {
					return
				}
				failures[i] = p.deliverShieldAlert(ctx, pending[i])
			}
		})
	}
	deliveries.Wait()
	return errors.Join(append(failures, ctx.Err())...)
}

func (p *Proxy) deliverShieldAlert(ctx context.Context, item shieldAlert) error {
	if time.Since(item.queued) > shieldAlertMaxAge {
		return nil
	}
	p.mu.RLock()
	site := p.sites[strings.ToLower(item.domain)]
	current := site != nil && site.ID == item.siteID && site.Enabled
	p.mu.RUnlock()
	if !current {
		return nil
	}
	msg := fmt.Sprintf("NiuB WAF 告警：站点 %s 已触发接口自动加盾（规则 %d）。", item.domain, item.ruleID)
	fields := map[string]any{"site_id": item.siteID, "domain": item.domain, "rule_id": item.ruleID}
	delivered, err := p.notifyChannels(ctx, store.AlertAutoShield, msg, fields)
	if delivered || err != nil {
		p.alertMu.Lock()
		if p.lastShield == nil {
			p.lastShield = make(map[int64]time.Time)
		}
		p.lastShield[item.siteID] = time.Now()
		p.alertMu.Unlock()
	}
	return err
}
