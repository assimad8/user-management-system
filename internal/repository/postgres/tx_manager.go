package postgres

import (
	"context"
	"database/sql"
	"fmt"
)

type TxManager struct {
	db *sql.DB
}

func NewTxManager(db *sql.DB) *TxManager {
	return &TxManager{db: db}
}

// Execute runs fn inside a real database transaction. It hands fn a
// context carrying the active *sql.Tx — any repository call made with
// THAT context (not the original one) will participate in this same
// transaction. Returning an error from fn rolls everything back;
// returning nil commits. A panic inside fn also rolls back, then
// re-panics rather than swallowing it — a panic usually means a real
// programmer error, not something to silently paper over.
func (m *TxManager) Execute(ctx context.Context, fn func(ctx context.Context) error) (err error) {
	tx, beginErr := m.db.BeginTx(ctx, nil)
	if beginErr != nil {
		return fmt.Errorf("begin transaction: %w", beginErr)
	}

	txCtx := context.WithValue(ctx, txContextKey{}, tx)

	defer func() {
		if p := recover(); p != nil {
			_ = tx.Rollback()
			panic(p)
		}
		if err != nil {
			_ = tx.Rollback()
			return
		}
		err = tx.Commit()
	}()

	err = fn(txCtx)
	return err
}
