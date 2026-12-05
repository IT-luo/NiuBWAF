package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"niubwaf/internal/store"
)

func operationsHandler(t *testing.T) (*API, func(string, string, string, string) *httptest.ResponseRecorder) {
	t.Helper()
	a := newReplayTestAPI(t)
	return a, operationsRequests(a)
}

func operationsRequests(a *API) func(string, string, string, string) *httptest.ResponseRecorder {
	handler := a.Handler(http.NotFoundHandler())
	return func(role, method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		token, csrf := a.issueConsoleSession(consoleIdentity{Username: "fixture", Role: role})
		r.AddCookie(&http.Cookie{Name: "niub_admin", Value: token})
		r.Header.Set("X-NiuB-CSRF", csrf)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
}

func TestSecurityEventGroupsSeparateZeroRuleRejectionReasons(t *testing.T) {
	a, request := operationsHandler(t)
	stamp := time.Now().Add(-time.Minute)
	const parseFailure = "请求体解析失败"
	const inspectionFailure = "请求体无法送检"
	for _, message := range []string{parseFailure, inspectionFailure, parseFailure} {
		if _, err := a.Store.DB.Exec(`INSERT INTO attack_logs(ts,site_id,domain,client_ip,country,method,url,action,rule_id,msg,severity,status,req_id)
			VALUES(?,1,'api.example.com','203.0.113.25','','POST','/upload','waf',0,?,'HIGH',400,'req')`, stamp.Format(logTimeLayout), message); err != nil {
			t.Fatal(err)
		}
	}
	list := request(roleViewer, http.MethodGet, "/api/logs/groups", "")
	var groups struct {
		Snapshot string               `json:"snapshot"`
		Groups   []securityEventGroup `json:"groups"`
	}
	if err := json.Unmarshal(list.Body.Bytes(), &groups); list.Code != 200 || err != nil || len(groups.Groups) != 2 {
		t.Fatalf("expected groups for both reasons, got %d %s", list.Code, list.Body)
	}
	if groups.Groups[0].Latest.Description != parseFailure || groups.Groups[0].Count != 2 ||
		groups.Groups[1].Latest.Description != inspectionFailure || groups.Groups[1].Count != 1 {
		t.Fatalf("unexpected reason groups: %s", list.Body)
	}
	params := url.Values{"snapshot": {groups.Snapshot}, "group": {groups.Groups[1].Key}}
	detail := request(roleViewer, http.MethodGet, "/api/logs/groups?"+params.Encode(), "")
	var entries struct {
		List []describedAttackLog `json:"list"`
	}
	if err := json.Unmarshal(detail.Body.Bytes(), &entries); detail.Code != 200 || err != nil || len(entries.List) != 1 || entries.List[0].Description != inspectionFailure {
		t.Fatalf("expected only the selected rejection reason, got %d %s", detail.Code, detail.Body)
	}
}

func TestSecurityEventGroupSnapshotExcludesDelayedRows(t *testing.T) {
	for _, mode := range []string{store.LogStorageSQLite, store.LogStorageFile} {
		t.Run(mode, func(t *testing.T) {
			st, err := store.OpenWithLogStorage(filepath.Join(t.TempDir(), "groups.db"), mode)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(st.Close)
			a := New(st, nil)
			request := operationsRequests(a)
			stamp := time.Now().Add(-20 * time.Minute)
			const path = "/api/logs/groups"
			const domain = "api.example.com"
			const ip = "203.0.113.25"
			seedReplayAPILog(t, a, stamp, 1, domain, ip, "waf", "/sqlite-first")
			appendFile := func(reqID string) {
				t.Helper()
				if err := st.LogAttack(&store.AttackLog{Ts: stamp.Format(logTimeLayout), SiteID: 1, Domain: domain, ClientIP: ip,
					Method: "POST", URL: "/" + reqID, ReqID: reqID, Action: "waf", RuleID: 941100, Status: 403}); err != nil {
					t.Fatal(err)
				}
				deadline := time.Now().Add(5 * time.Second)
				for {
					entry, err := st.AttackByRequestID(context.Background(), reqID)
					if err == nil && entry.ReqID == reqID {
						return
					}
					if time.Now().After(deadline) {
						t.Fatalf("file log %q was not flushed: %v", reqID, err)
					}
					time.Sleep(10 * time.Millisecond)
				}
			}
			initial := 1
			if mode == store.LogStorageFile {
				appendFile("file-first")
				initial++
			}
			var list struct {
				Snapshot    string               `json:"snapshot"`
				TotalEvents int                  `json:"total_events"`
				Groups      []securityEventGroup `json:"groups"`
			}
			readGroups := func(path string) {
				t.Helper()
				response := request(roleViewer, http.MethodGet, path, "")
				if err := json.Unmarshal(response.Body.Bytes(), &list); response.Code != 200 || err != nil || len(list.Groups) != 1 {
					t.Fatalf("unexpected groups: %d %s", response.Code, response.Body)
				}
			}
			readGroups(path)
			if list.TotalEvents != initial || list.Groups[0].Count != initial {
				t.Fatalf("initial groups have unexpected counts: %+v", list)
			}
			params := url.Values{"snapshot": {list.Snapshot}}
			seedReplayAPILog(t, a, stamp, 1, domain, ip, "waf", "/sqlite-delayed")
			if mode == store.LogStorageFile {
				appendFile("file-delayed")
			}
			readGroups(path + "?" + params.Encode())
			if list.TotalEvents != initial || list.Groups[0].Count != initial {
				t.Fatalf("the original snapshot contains delayed events: %+v", list)
			}
			params.Set("group", list.Groups[0].Key)
			detail := request(roleViewer, http.MethodGet, path+"?"+params.Encode(), "")
			if detail.Code != 200 || strings.Contains(detail.Body.String(), "delayed") {
				t.Fatalf("the original snapshot contains delayed details: %d %s", detail.Code, detail.Body)
			}
			readGroups(path)
			if list.TotalEvents != 2*initial || list.Groups[0].Count != 2*initial {
				t.Fatalf("a refreshed snapshot missed delayed events: %+v", list)
			}
		})
	}
}

func TestSecurityEventGroupsKeepCountsAndDetails(t *testing.T) {
	a, request := operationsHandler(t)
	base := time.Now().Add(-25 * time.Minute)
	base = time.Date(base.Year(), base.Month(), base.Day(), base.Hour(), base.Minute()/5*5, 0, 0, base.Location())
	seedReplayAPILog(t, a, base, 1, "api.example.com", "203.0.113.25", "waf", "/upload")
	seedReplayAPILog(t, a, base.Add(time.Minute), 1, "api.example.com", "203.0.113.25", "waf", "/upload?private=secret")
	seedReplayAPILog(t, a, base.Add(5*time.Minute), 1, "api.example.com", "203.0.113.25", "waf", "/checkout")
	seedReplayAPILog(t, a, base.Add(time.Minute), 2, "internal.example.com", "203.0.113.25", "waf", "/upload")
	if _, err := a.Store.DB.Exec(`UPDATE attack_logs SET status=200 WHERE site_id=2`); err != nil {
		t.Fatal(err)
	}
	const path = "/api/logs/groups"
	w := request(roleViewer, "GET", path, "")
	if w.Code != 200 {
		t.Fatalf("groups returned %d: %s", w.Code, w.Body)
	}
	var groups struct {
		TotalEvents int    `json:"total_events"`
		TotalGroups int    `json:"total_groups"`
		Snapshot    string `json:"snapshot"`
		Groups      []struct {
			Key   string `json:"key"`
			Count int    `json:"count"`
		} `json:"groups"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &groups); err != nil {
		t.Fatal(err)
	}
	if groups.TotalEvents != 3 || groups.TotalGroups != 2 || len(groups.Groups) != 2 || groups.Groups[1].Count != 2 {
		t.Fatalf("unexpected counts: %s", w.Body)
	}
	w = request(roleViewer, "GET", fmt.Sprintf("%s?snapshot=%s&group=%s", path, groups.Snapshot, groups.Groups[1].Key), "")
	if w.Code != 200 || strings.Contains(w.Body.String(), "private") || !strings.Contains(w.Body.String(), "query_redacted") {
		t.Fatalf("unexpected details: %d %s", w.Code, w.Body)
	}
}

func TestRuleSimulationUsesDraftWithoutApplyingIt(t *testing.T) {
	a, request := operationsHandler(t)
	const path = "/api/rules/simulate"
	const body = `{"draft":{"name":"upload","conditions":"[{\"field\":\"path\",\"op\":\"eq\",\"value\":\"/upload\"},{\"field\":\"method\",\"op\":\"eq\",\"value\":\"POST\"}]","action":"block","enabled":true,"shadow":true},"sample":{"method":"%s","uri":"/upload","ip":"203.0.113.25"}}`
	if w := request(roleViewer, "POST", path, fmt.Sprintf(body, "POST")); w.Code != 403 {
		t.Fatalf("viewer simulation returned %d", w.Code)
	}
	for _, item := range []struct{ method, want string }{{"POST", "match"}, {"GET", "no_match"}} {
		w := request(roleOperator, "POST", path, fmt.Sprintf(body, item.method))
		if w.Code != 200 || !strings.Contains(w.Body.String(), `"result":"`+item.want+`"`) {
			t.Fatalf("simulate %s returned %d: %s", item.method, w.Code, w.Body)
		}
	}
	if rules, err := a.Store.ListRules(); err != nil || len(rules) != 0 {
		t.Fatalf("simulation changed stored rules: %+v %v", rules, err)
	}
}

func TestSecurityEventGroupsReturnsBusyBeforeScanning(t *testing.T) {
	_, request := operationsHandler(t)
	for range cap(eventGroupSlots) {
		eventGroupSlots <- struct{}{}
	}
	defer func() {
		for range cap(eventGroupSlots) {
			<-eventGroupSlots
		}
	}()
	response := request(roleViewer, http.MethodGet, "/api/logs/groups", "")
	if response.Code != http.StatusTooManyRequests || response.Header().Get("Retry-After") == "" {
		t.Fatalf("unexpected busy response: %d %s", response.Code, response.Body)
	}
}
func TestSecurityEventGroupsIncludeOlderVisibleLogsByDefault(t *testing.T) {
	a, request := operationsHandler(t)
	stamp := time.Now().Add(-8 * time.Hour).Format(logTimeLayout)
	if _, err := a.Store.DB.Exec(`INSERT INTO attack_logs(ts,site_id,domain,client_ip,country,method,url,action,rule_id,msg,severity,status,req_id)
		VALUES(?,1,'api.example.com','203.0.113.25','','GET','/blocked','waf',1,'Blocked','HIGH',403,'req')`, stamp); err != nil {
		t.Fatal(err)
	}
	const endpoint = "/api/logs/groups"
	grouped := request(roleViewer, http.MethodGet, endpoint, "")
	var result struct {
		Hours    int
		Snapshot string
		Groups   []securityEventGroup
	}
	if err := json.Unmarshal(grouped.Body.Bytes(), &result); grouped.Code != 200 || err != nil || result.Hours != 24 || len(result.Groups) != 1 {
		t.Fatalf("recent 24h groups = %d %s", grouped.Code, grouped.Body)
	}
	narrow := request(roleViewer, http.MethodGet, endpoint+"?hours=1", "")
	if narrow.Code != 200 || !strings.Contains(narrow.Body.String(), `"total_events":0`) {
		t.Fatalf("recent 1h groups = %d %s", narrow.Code, narrow.Body)
	}
	query := url.Values{"hours": {"24"}, "group": {result.Groups[0].Key}, "snapshot": {result.Snapshot}}
	details := request(roleViewer, http.MethodGet, endpoint+"?"+query.Encode(), "")
	if details.Code != 200 || !strings.Contains(details.Body.String(), `"total":1`) {
		t.Fatalf("group details = %d %s", details.Code, details.Body)
	}
	invalid := request(roleViewer, http.MethodGet, endpoint+"?hours=10000", "")
	if invalid.Code != http.StatusBadRequest {
		t.Fatalf("invalid range = %d %s", invalid.Code, invalid.Body)
	}
}
