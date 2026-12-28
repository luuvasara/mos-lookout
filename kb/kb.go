// Package kb holds the knowledge base. rules.json is data in the form of
// Lookout for Unraid's rules.json, with the added fields confidence, harmless,
// source and containers, which that program ignores.
package kb

import _ "embed"

//go:embed rules.json
var Rules []byte
