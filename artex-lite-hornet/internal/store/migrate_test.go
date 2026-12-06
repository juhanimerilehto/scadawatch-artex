package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
)

// A workspace created by an earlier build (schema v1) opens and keeps its usage.
func TestMigrateV1ToV2(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "ws.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	v1 := schemaV1
	// Rebuild the v1 llm_usage table: the same schema without the new column.
	if _, err := db.ExecContext(ctx, v1); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`DROP TABLE llm_usage`,
		`CREATE TABLE llm_usage (id INTEGER PRIMARY KEY, engagement_id INTEGER NOT NULL REFERENCES engagement(id) ON DELETE CASCADE,
node_id INTEGER REFERENCES node(id) ON DELETE SET NULL, model TEXT NOT NULL, input_tokens INTEGER NOT NULL DEFAULT 0,
output_tokens INTEGER NOT NULL DEFAULT 0, at INTEGER NOT NULL)`,
		`PRAGMA user_version = 1`,
	} {
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()

	st, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("open v1 workspace: %v", err)
	}
	defer st.Close()
	if v, _ := st.Version(ctx); v != SchemaVersion {
		t.Fatalf("version = %d, want %d", v, SchemaVersion)
	}
	e, err := st.CreateEngagement(ctx, "x", ModeLab, "g", []string{"127.0.0.1"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.AddUsage(ctx, 0, "m", 1000, 10, 800); err != nil {
		t.Fatal(err)
	}
	if u, _ := e.NodeUsage(ctx, 0); u.CacheRead != 800 || u.Calls != 1 {
		t.Fatalf("usage after migration = %+v", u)
	}
}
