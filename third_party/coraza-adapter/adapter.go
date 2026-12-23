// Package niubadapter delegates to Coraza's pinned built-in operators and
// transformations. Revalidate this adapter when upgrading Coraza.
package niubadapter

import (
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/internal/operators"
	"github.com/corazawaf/coraza/v3/internal/transformations"
)

func Regex(options plugintypes.OperatorOptions) (plugintypes.Operator, error) {
	return operators.Get("rx", options)
}

func CompressWhitespace() plugintypes.Transformation {
	fn, err := transformations.GetTransformation("compressWhitespace")
	if err != nil {
		panic(err)
	}
	return fn
}
