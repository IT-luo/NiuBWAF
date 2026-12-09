package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"niubwaf/internal/background"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"niubwaf/internal/store"
)

var alertClient = &http.Client{
	Timeout:       6 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

var (
	errAlertEndpoint = errors.New("告警地址无效，需使用 HTTP 或 HTTPS")
	errAlertPayload  = errors.New("告警消息格式无效")
	errAlertTimeout  = errors.New("告警请求超时")
	errAlertRequest  = errors.New("告警请求失败，请检查连接和证书")
	errAlertRejected = errors.New("机器人未接受告警消息")
)

type alertHTTPError int

func (e alertHTTPError) Error() string { return fmt.Sprintf("告警推送返回 %d", e) }

const (
	attackAlertInterval  = 5 * time.Second
	spikeQueueLimit      = 128
	spikeDeliveryWorkers = 8
)

type attackSpikeAlert struct {
	siteID                   int64
	domain, message          string
	count, window, threshold int
	expires                  time.Time
}

// Keep storage polling independent of delivery, which may wait on several channels.
func (p *Proxy) alertLoop(ctx context.Context) {
	t := background.Open(ctx, "proxy.attack-alerts")
	defer t.Close()
	tick := time.NewTicker(attackAlertInterval)
	defer tick.Stop()
	delivery := make(chan attackSpikeAlert)
	finished := make(chan int64, spikeDeliveryWorkers)
	var workers sync.WaitGroup
	for range spikeDeliveryWorkers {
		workers.Go(func() {
			for {
				select {
				case <-ctx.Done():
					return
				case notice := <-delivery:
					p.deliverSpikeAlert(ctx, notice)
					select {
					case finished <- notice.siteID:
					case <-ctx.Done():
						return
					}
				}
			}
		})
	}
	defer workers.Wait()
	var pending []attackSpikeAlert
	outstanding := make(map[int64]bool)
	var lastEnd time.Time
	for {
		var dispatch chan attackSpikeAlert
		var next attackSpikeAlert
		if len(pending) != 0 {
			dispatch, next = delivery, pending[0]
		}
		select {
		case <-ctx.Done():
			return
		case dispatch <- next:
			pending[0] = attackSpikeAlert{}
			pending = pending[1:]
		case siteID := <-finished:
			delete(outstanding, siteID)
		case <-tick.C:
			now := time.Now()
			pending = slices.DeleteFunc(pending, func(notice attackSpikeAlert) bool {
				if now.Before(notice.expires) {
					return false
				}
				delete(outstanding, notice.siteID)
				return true
			})
			// Leave time for the asynchronous log writer before finalizing seconds.
			end := now.Truncate(time.Second).Add(-2 * time.Second)
			if !end.After(lastEnd) {
				continue
			}
			firstEnd := lastEnd.Add(time.Second)
			if lastEnd.IsZero() {
				firstEnd = end.Add(-attackAlertInterval)
			}
			t.Begin()
			notices, err := p.collectAttackSpikes(ctx, firstEnd, end, outstanding)
			t.End(ctx, err)
			if err != nil {
				log.Printf("读取攻击告警窗口失败: %v", err)
				continue
			}
			lastEnd = end
			if available := spikeQueueLimit - len(pending); len(notices) > available {
				log.Printf("攻击激增告警队列已满，丢弃 %d 次告警", len(notices)-available)
				notices = notices[:available]
			}
			for _, notice := range notices {
				outstanding[notice.siteID] = true
				pending = append(pending, notice)
			}
		}
	}
}

func (p *Proxy) shieldAlertLoop(ctx context.Context, drain <-chan struct{}) {
	t := background.Open(ctx, "proxy.shield-alerts")
	defer t.Close()
	run := func() {
		t.Begin()
		t.End(ctx, p.checkShieldAlerts(ctx))
	}
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-drain:
			run()
			return
		case <-tick.C:
			if ctx.Err() == nil {
				run()
			}
		}
	}
}

func (p *Proxy) collectAttackSpikes(ctx context.Context, firstEnd, end time.Time, outstanding map[int64]bool) ([]attackSpikeAlert, error) {
	if p.Store.GetSetting("alert_enabled") != "on" {
		p.Store.ClearSiteAttackAlertIndex()
		return nil, nil
	}
	window := repSettingInt(p.Store, "alert_window", 60, 10, 3600)
	freshness := time.Duration(min(window, 30)) * time.Second
	if earliest := end.Add(-freshness); firstEnd.Before(earliest) {
		firstEnd = earliest
	}
	expires := end.Add(freshness)
	threshold := repSettingInt(p.Store, "alert_threshold", 50, 1, 1000000)
	cooldown := repSettingInt(p.Store, "alert_cooldown", 300, 10, 86400)
	bySite := p.Store.AlertRoutingMode() == store.AlertSubscriptionsMode
	var subs []store.AlertSubscription
	if bySite {
		var err error
		subs, err = p.Store.ListAlertSubscriptions()
		if err != nil {
			return nil, err
		}
		if !slices.ContainsFunc(subs, func(sub store.AlertSubscription) bool { return sub.Enabled && sub.Event == store.AlertAttackSpike }) {
			p.Store.ClearSiteAttackAlertIndex()
			return nil, nil
		}
	} else {
		p.Store.ClearSiteAttackAlertIndex()
		p.alertMu.Lock()
		due := p.legacyAlertDue(time.Duration(cooldown) * time.Second)
		p.alertMu.Unlock()
		if outstanding[0] || !due {
			return nil, nil
		}
	}
	counts, err := p.Store.AlertAttackPeaks(ctx, firstEnd, end, time.Duration(window)*time.Second, bySite)
	if err != nil {
		return nil, err
	}
	if bySite {
		notices := p.subscribedAttackSpikes(ctx, subs, counts, window, threshold, cooldown, outstanding)
		for i := range notices {
			notices[i].expires = expires
		}
		return notices, nil
	}
	count := counts[0]
	if count < threshold {
		return nil, nil
	}
	p.alertMu.Lock()
	defer p.alertMu.Unlock()
	if ctx.Err() != nil || p.Store.AlertRoutingMode() != "legacy" || p.Store.GetSetting("alert_enabled") != "on" ||
		!p.legacyAlertDue(time.Duration(cooldown)*time.Second) {
		return nil, nil
	}
	msg := fmt.Sprintf("NiuB WAF 告警：%d 秒内检测到 %d 次攻击事件，已达到阈值 %d。", window, count, threshold)
	return []attackSpikeAlert{{message: msg, count: count, window: window, threshold: threshold,
		expires: expires}}, nil
}

// The caller holds alertMu. Keep the spike cooldown across routing changes.
func (p *Proxy) legacyAlertDue(cooldown time.Duration) bool {
	return time.Since(p.lastAlert) >= cooldown && time.Since(p.lastSubscribedSpike) >= cooldown
}

func (p *Proxy) deliverSpikeAlert(ctx context.Context, notice attackSpikeAlert) {
	if ctx.Err() != nil || !time.Now().Before(notice.expires) || p.Store.GetSetting("alert_enabled") != "on" ||
		(notice.siteID > 0) != (p.Store.AlertRoutingMode() == store.AlertSubscriptionsMode) {
		return
	}
	fields := map[string]any{"count": notice.count, "window": notice.window, "threshold": notice.threshold}
	var channels map[string][]int64
	if notice.siteID > 0 {
		p.mu.RLock()
		site := p.sites[strings.ToLower(notice.domain)]
		current := site != nil && site.ID == notice.siteID && site.Enabled
		p.mu.RUnlock()
		if !current {
			return
		}
		subs, err := p.Store.ListAlertSubscriptions()
		if err != nil {
			log.Printf("读取告警投递订阅失败: %v", err)
			return
		}
		channels = matchingAlertChannels(subs, store.AlertAttackSpike, []int64{notice.siteID})
		if len(channels) == 0 {
			return
		}
		fields["domain"] = notice.domain
	}
	if ctx.Err() != nil || !time.Now().Before(notice.expires) || p.Store.GetSetting("alert_enabled") != "on" ||
		(notice.siteID > 0) != (p.Store.AlertRoutingMode() == store.AlertSubscriptionsMode) {
		return
	}
	now := time.Now()
	cooldown := time.Duration(repSettingInt(p.Store, "alert_cooldown", 300, 10, 86400)) * time.Second
	p.alertMu.Lock()
	if notice.siteID > 0 {
		if !p.siteSpikeDueAt(notice.siteID, now, cooldown) {
			p.alertMu.Unlock()
			return
		}
		if p.lastSiteSpike == nil {
			p.lastSiteSpike = make(map[int64]time.Time)
		}
		p.lastSiteSpike[notice.siteID] = now
		p.lastSubscribedSpike = now
	} else {
		if !p.legacyAlertDue(cooldown) {
			p.alertMu.Unlock()
			return
		}
		p.lastAlert = now
	}
	p.alertMu.Unlock()
	// Freshness limits when delivery can start. Each selected channel has its
	// own HTTP timeout, so a slow channel cannot consume the others' budget.
	p.deliverAlert(ctx, store.AlertAttackSpike, notice.message, fields, notice.siteID, channels)
	p.Store.Audit("system", "触发告警", notice.message)
	if p.Hub != nil {
		p.Hub.Broadcast(map[string]any{"type": "alert", "ts": nowStr(), "message": notice.message, "count": notice.count})
	}
}

// Notify 实现巡检通知接口。只要一个通道接收成功就视为已送达；部分通道失败
// 不返回错误，避免 monitor 重试时向已成功的通道重复推送。
func (p *Proxy) Notify(ctx context.Context, event, message string, fields map[string]any) (delivered bool, err error) {
	delivered, err = p.notifyChannels(ctx, event, message, fields)
	if delivered {
		return true, nil
	}
	return false, err
}

func (p *Proxy) notifyChannels(ctx context.Context, event, message string, fields map[string]any) (delivered bool, err error) {
	if p.Store.GetSetting("alert_enabled") != "on" {
		return false, nil
	}

	siteID, _ := fields["site_id"].(int64)
	var channels map[string][]int64
	routingEvent := alertRoutingEvent(event)
	mode := p.Store.AlertRoutingMode()
	if mode == store.AlertSubscriptionsMode && routingEvent != "" {
		sites := []int64{siteID}
		if routingEvent == store.AlertCertificateExpiry {
			sites, err = p.certificateAlertSites(ctx, fields)
			if err != nil {
				return false, errors.New("读取证书告警站点失败")
			}
		}
		subs, err := p.Store.ListAlertSubscriptions()
		if err != nil {
			return false, errors.New("读取告警订阅失败")
		}
		channels = matchingAlertChannels(subs, routingEvent, sites)
	} else if routingEvent == store.AlertAutoShield {
		return false, nil
	} else if routingEvent == store.AlertCertificateExpiry {
		key, _ := fields["key"].(string)
		if raw, ok := strings.CutPrefix(key, "cert:site:"); ok {
			siteID, _ = strconv.ParseInt(raw, 10, 64)
		}
	}
	if ctx.Err() != nil || p.Store.GetSetting("alert_enabled") != "on" || (routingEvent != "" && mode != p.Store.AlertRoutingMode()) {
		return false, nil
	}
	return p.deliverAlert(ctx, event, message, fields, siteID, channels)
}

func (p *Proxy) deliverAlert(ctx context.Context, event, message string, fields map[string]any, siteID int64, channels map[string][]int64) (delivered bool, err error) {
	webhook := make(map[string]any, len(fields)+4)
	for key, value := range fields {
		webhook[key] = value
	}
	// 保留通知自身的语义，调用方 fields 不能覆盖这些固定字段。
	webhook["event"] = event
	webhook["message"] = message
	webhook["ts"] = nowStr()
	text := map[string]any{"msgtype": "text", "text": map[string]string{"content": message}}

	var failures []error
	for _, channel := range store.AlertChannels() {
		if err := ctx.Err(); err != nil {
			return delivered, errors.Join(append(failures, err)...)
		}
		siteIDs, selected := channels[channel]
		if channels != nil && !selected {
			continue
		}
		channelSiteID := siteID
		if selected {
			channelSiteID = 0
			if len(siteIDs) == 1 {
				channelSiteID, siteIDs = siteIDs[0], nil
			}
		}
		u := strings.TrimSpace(p.Store.GetSetting("alert_" + channel))
		if u == "" {
			if channels != nil {
				p.recordAlertChannel(event, channelSiteID, siteIDs, channel, "not_configured")
			}
			continue
		}
		var payload any = text
		if channel == "webhook" {
			if selected {
				delete(webhook, "site_id")
				delete(webhook, "site_ids")
			}
			if channelSiteID > 0 {
				webhook["site_id"] = channelSiteID
			}
			if len(siteIDs) > 0 {
				webhook["site_ids"] = siteIDs
			}
			payload = webhook
		}
		result := p.sendAlertChannel(ctx, event, channelSiteID, siteIDs, channel, u, payload)
		if result != nil {
			failures = append(failures, fmt.Errorf("%s: %w", channel, result))
		} else {
			delivered = true
		}
	}
	return delivered, errors.Join(failures...)
}

func (p *Proxy) postJSONContext(ctx context.Context, rawURL string, payload any, robot bool) error {
	if !strings.HasPrefix(rawURL, "http://") && !strings.HasPrefix(rawURL, "https://") {
		return errAlertEndpoint
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return errAlertPayload
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, bytes.NewReader(body))
	if err != nil || req.URL.Hostname() == "" {
		return errAlertEndpoint
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := alertClient.Do(req)
	if err != nil {
		// http.Client errors can include the full URL and its access token.
		if errors.Is(err, context.DeadlineExceeded) {
			return errAlertTimeout
		}
		return errAlertRequest
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return alertHTTPError(resp.StatusCode)
	}
	if robot {
		const maxRobotReplySize = 4096
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxRobotReplySize+1))
		if errors.Is(err, context.DeadlineExceeded) {
			return errAlertTimeout
		}
		if err != nil {
			return errAlertRequest
		}
		var reply struct {
			ErrCode *int `json:"errcode"`
		}
		if len(body) > maxRobotReplySize || json.Unmarshal(body, &reply) != nil || reply.ErrCode == nil || *reply.ErrCode != 0 {
			return errAlertRejected
		}
	}
	return nil
}

func (p *Proxy) sendAlertChannel(ctx context.Context, event string, siteID int64, siteIDs []int64, channel, url string, payload any) error {
	err := p.postJSONContext(ctx, url, payload, channel != "webhook")
	var httpErr alertHTTPError
	var reason string
	switch {
	case err == nil:
	case errors.Is(err, errAlertEndpoint):
		reason = "invalid_endpoint"
	case errors.Is(err, errAlertPayload):
		reason = "invalid_payload"
	case errors.Is(err, errAlertTimeout):
		reason = "timeout"
	case errors.Is(err, errAlertRejected):
		reason = "rejected"
	case errors.As(err, &httpErr):
		reason = "http_error"
	default:
		reason = "request_failed"
	}
	p.recordAlertChannel(event, siteID, siteIDs, channel, reason)
	return err
}

func (p *Proxy) recordAlertChannel(event string, siteID int64, siteIDs []int64, channel, reason string) {
	if routingEvent := alertRoutingEvent(event); routingEvent != "" {
		event = routingEvent
	}
	if err := p.Store.RecordAlertDelivery(store.AlertDelivery{Event: event, SiteID: siteID, SiteIDs: siteIDs, Channel: channel, Reason: reason}); err != nil {
		log.Printf("无法保存告警投递结果: %v", err)
	}
}

// AlertTest 同步向已配置通道发送测试消息，返回各通道结果，供控制台验证连通性
func (p *Proxy) AlertTest() map[string]string {
	msg := "NiuB WAF 告警测试：通知通道连通性验证。"
	out := map[string]string{}
	for _, name := range store.AlertChannels() {
		u := strings.TrimSpace(p.Store.GetSetting("alert_" + name))
		if u == "" {
			out[name] = "未配置"
			continue
		}
		var payload any
		if name == "webhook" {
			payload = map[string]any{"event": "test", "message": msg, "ts": nowStr()}
		} else {
			payload = map[string]any{"msgtype": "text", "text": map[string]string{"content": msg}}
		}
		if err := p.sendAlertChannel(context.Background(), "test", 0, nil, name, u, payload); err != nil {
			out[name] = "失败: " + err.Error()
		} else {
			out[name] = "成功"
		}
	}
	return out
}
