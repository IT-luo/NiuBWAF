package service

import (
	"fmt"

	"niubwaf/internal/store"
)

type ConfigRuntime interface {
	ApplyConfig() error
	RefreshReputation()
}

type ConfigImporter struct {
	Store interface {
		ApplyConfigImport(*store.ConfigPackage, string, store.ConfigApplyExpectation) (*store.ConfigImportPreview, error)
	}
	Runtime ConfigRuntime
}

// Apply returns a non-nil preview with an error only when the database commit
// succeeded but the runtime could not publish it. Audit the commit in either case.
func (s ConfigImporter) Apply(pkg *store.ConfigPackage, mode string, expect store.ConfigApplyExpectation, audit func(string)) (*store.ConfigImportPreview, error) {
	preview, err := s.Store.ApplyConfigImport(pkg, mode, expect)
	if err != nil {
		return nil, err
	}
	deletes := 0
	for _, stat := range preview.Stats {
		deletes += stat.Delete
	}
	audit(fmt.Sprintf("mode=%s deletes=%d diff=%d", preview.Mode, deletes, len(preview.Diff)))
	if s.Runtime != nil {
		if err := s.Runtime.ApplyConfig(); err != nil {
			return preview, err
		}
		if preview.ReputationChanged {
			s.Runtime.RefreshReputation()
		}
	}
	return preview, nil
}
