package service

import (
	"context"
	"errors"

	"niubwaf/internal/store"
)

var ErrIncompleteStats = errors.New("incomplete traffic statistics")

type Report struct {
	Stats                          store.Stats
	Sites                          []store.Site
	IPs, Rules, Domains, Countries []store.KV
	Logs                           []store.AttackLog
	TotalLogs                      int
}

func LoadReport(db *store.Store) (*Report, error) {
	return LoadReportContext(context.Background(), db)
}

func LoadReportContext(ctx context.Context, db *store.Store) (*Report, error) {
	r := Report{Stats: db.StatsContext(ctx)}
	if r.Stats.Incomplete {
		return nil, ErrIncompleteStats
	}
	var err error
	if r.Sites, err = db.ListSites(); err != nil {
		return nil, err
	}
	if r.IPs, err = db.TopIPs(10); err != nil {
		return nil, err
	}
	if r.Rules, err = db.TopRules(10); err != nil {
		return nil, err
	}
	if r.Domains, err = db.TopDomains(10); err != nil {
		return nil, err
	}
	if r.Countries, err = db.TopCountries(10); err != nil {
		return nil, err
	}
	if r.Logs, r.TotalLogs, err = db.QueryLogs("", "", "", 50, 0); err != nil {
		return nil, err
	}
	return &r, nil
}
