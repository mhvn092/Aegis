//go:build embed_windivert

package assets

import _ "embed"

var SentinelExe []byte

//go:embed wd/WinDivert.dll
var WinDivertDLL []byte

//go:embed wd/WinDivert64.sys
var WinDivertSYS []byte
