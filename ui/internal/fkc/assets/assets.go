// Package assets — скрипт, который F_ckCensor встраивает в Яндекс Музыку.
package assets

import _ "embed"

//go:embed inject.js
var InjectJS []byte
