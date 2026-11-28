package v2

import "embed"

// FS embeds all SECRA v2 SQL migration files (*.up.sql and *.down.sql).
//
//go:embed *.sql
var FS embed.FS
