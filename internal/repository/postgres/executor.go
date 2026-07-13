package postgres

import (
	"context"
	"database/sql"
)

// SQLExecutor is the common surface of *sql.DB and *sql.Tx — just the
// methods repositories actually call. Both types satisfy this
// interface, which is what lets the same repository code run either
// against the plain connection pool or inside an active transaction.
type SQLExecutor interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

type txContextKey struct{}

// executorFromContext returns the active transaction if TxManager.Execute
// has started one for this context, otherwise falls back to the plain
// connection pool. Repositories call this at the top of every method
// instead of touching their stored *sql.DB directly — that one line is
// what makes them transaction-aware without knowing it.
func executorFromContext(ctx context.Context, fallback SQLExecutor) SQLExecutor {
	if tx, ok := ctx.Value(txContextKey{}).(*sql.Tx); ok {
		return tx
	}
	return fallback
}
