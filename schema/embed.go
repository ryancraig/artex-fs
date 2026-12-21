// Package schema embeds the closed CUE contracts of ARTEX-FS.
package schema

import "embed"

// Files holds every embedded CUE contract file in this package.
//
//go:embed *.cue
var Files embed.FS // semscope: allow(NASA-P10-06) go:embed requires a package variable
