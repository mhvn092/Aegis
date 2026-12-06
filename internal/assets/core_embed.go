//go:build embed_core

package assets

import _ "embed"

//go:embed core/AegisCore.exe
var CoreExe []byte
