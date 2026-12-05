// SPDX-License-Identifier: Apache-2.0

package collections

import (
	"encoding/json"
	"regexp"
	"testing"

	"github.com/corazawaf/coraza/v3/internal/corazarules"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/corazawaf/coraza/v3/types/variables"
)

func TestConcatKeyedCollectionLookupCompatibility(t *testing.T) {
	query := NewNamedCollection(variables.ArgsGet)
	body := NewNamedCollection(variables.ArgsPost)
	path := NewNamedCollection(variables.ArgsPath)
	body.Add("Label", "Notebook")
	body.Add("label", "Pencil")
	path.Add("page", "catalog")
	values := NewConcatKeyed(variables.Args, query, body, path)
	names := NewConcatKeyed(variables.ArgsNames, query.Names(variables.ArgsGetNames), body.Names(variables.ArgsPostNames), path.Names(variables.Unknown))

	assertLookup := func(matches []types.MatchData, variable variables.RuleVariable, keys, values []string) {
		t.Helper()
		if len(matches) != len(keys) {
			t.Fatalf("got %d results, want %d", len(matches), len(keys))
		}
		for i, match := range matches {
			if match.Variable() != variable || match.Key() != keys[i] || match.Value() != values[i] {
				t.Fatalf("result %d = %v, %q, %q", i, match.Variable(), match.Key(), match.Value())
			}
			if match.Message() != "" || match.Data() != "" || match.ChainLevel() != 0 {
				t.Fatalf("result %d has rule-match metadata", i)
			}
		}
	}

	keys := []string{"Label", "label", "page"}
	wantValues := []string{"Notebook", "Pencil", "catalog"}
	first := values.FindAll()
	assertLookup(first, variables.Args, keys, wantValues)
	encoded, err := json.Marshal(first[0])
	want, wantErr := json.Marshal(corazarules.MatchData{Variable_: variables.Args, Key_: "Label", Value_: "Notebook"})
	if err != nil || wantErr != nil || string(encoded) != string(want) {
		t.Fatalf("collection lookup JSON = %s (%v), want %s (%v)", encoded, err, want, wantErr)
	}
	assertLookup(names.FindAll(), variables.ArgsNames, keys, keys)
	assertLookup(values.FindString(""), variables.Args, keys, wantValues)
	assertLookup(values.FindString("LABEL"), variables.Args, keys[:2], wantValues[:2])
	assertLookup(names.FindRegex(regexp.MustCompile("^label$")), variables.ArgsNames, keys[:2], keys[:2])

	first[0] = first[1]
	assertLookup(values.FindAll(), variables.Args, keys, wantValues)
	assertLookup(body.FindAll(), variables.ArgsPost, keys[:2], wantValues[:2])
	body.Set("Label", []string{"Marker"})
	assertLookup(first[1:], variables.Args, keys[1:], wantValues[1:])
	assertLookup(values.FindAll(), variables.Args, []string{"Label", "page"}, []string{"Marker", "catalog"})
}

type collectionWithCachedResults struct {
	*Map
	results []types.MatchData
}

func (c collectionWithCachedResults) FindAll() []types.MatchData {
	return c.results
}

func TestConcatKeyedDoesNotAliasCustomResultSlice(t *testing.T) {
	base := NewMap(variables.ArgsPost)
	base.Add("Label", "Notebook")
	child := collectionWithCachedResults{Map: base, results: base.FindAll()}
	result := NewConcatKeyed(variables.Args, child).FindAll()
	result[0] = nil
	if child.results[0] == nil || child.results[0].Value() != "Notebook" {
		t.Fatal("caller overwrote a custom collection's cached result slot")
	}
}
