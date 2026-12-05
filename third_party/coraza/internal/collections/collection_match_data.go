// SPDX-License-Identifier: Apache-2.0

package collections

import (
	"encoding/json"

	"github.com/corazawaf/coraza/v3/internal/corazarules"
	"github.com/corazawaf/coraza/v3/types/variables"
)

// collectionMatchData represents a candidate before a rule runs.
type collectionMatchData struct {
	Variable_ variables.RuleVariable
	Key_      string
	Value_    string
}

func (m *collectionMatchData) Variable() variables.RuleVariable { return m.Variable_ }
func (m *collectionMatchData) Key() string                      { return m.Key_ }
func (m *collectionMatchData) Value() string                    { return m.Value_ }
func (m *collectionMatchData) Message() string                  { return "" }
func (m *collectionMatchData) Data() string                     { return "" }
func (m *collectionMatchData) ChainLevel() int                  { return 0 }

// MarshalJSON preserves the public collection lookup's previous representation.
func (m *collectionMatchData) MarshalJSON() ([]byte, error) {
	return json.Marshal(corazarules.MatchData{Variable_: m.Variable_, Key_: m.Key_, Value_: m.Value_})
}
