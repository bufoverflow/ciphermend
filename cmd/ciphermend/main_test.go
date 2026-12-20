package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bufoverflow/ciphermend/internal/model"
)

func TestExampleScan(t *testing.T) {
	const root = "../../examples/interop"
	for _, format := range []string{"json", "cbom"} {
		var out bytes.Buffer
		if err := execute(t.Context(), []string{"scan", "-root", root, "-config", "../../docs/examples/ciphermend.yml", "-recipes", "../../docs/examples/interop.json", "-format", format}, &out); err != nil {
			t.Fatal(err)
		}
		if !json.Valid(out.Bytes()) || strings.Contains(out.String(), "mac.Write(message)") {
			t.Fatal("unexpected output or source disclosure")
		}
		switch format {
		case "json":
			if !strings.Contains(out.String(), `"state": "planned"`) || !strings.Contains(out.String(), "core-library") {
				t.Fatal("missing plan")
			}
		case "cbom":
			if !strings.Contains(out.String(), "CycloneDX") {
				t.Fatal("missing CBOM")
			}
		}
	}
}
func TestInvalidInputs(t *testing.T) {
	for _, args := range [][]string{{}, {"unknown"}, {"scan", "-format", "bad"}, {"scan", "-osv", "-catalog", "a.json"}, {"serve"}, {"validate", "-format", "cbom"}, {"validate", "-root", t.TempDir()}, {"reconcile"}} {
		if err := execute(t.Context(), args, &bytes.Buffer{}); err == nil {
			t.Fatal(args)
		}
	}
}
func TestReconcile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pilot.db")
	db, err := openDB(path)
	if err != nil {
		t.Fatal(err)
	}
	ledger := model.Ledger{DB: db}
	now := time.Now()
	if _, ok, err := ledger.Begin(7, 200, 120, "pending", "hash", now); err != nil || !ok {
		t.Fatal("failed to reserve", err)
	}
	db.Close()
	args := []string{"reconcile", "-db", path, "-repo", "7", "-operation", "pending", "-nanos", "100"}
	for range 2 {
		if err := execute(t.Context(), args, &bytes.Buffer{}); err != nil {
			t.Fatal(err)
		}
	}
	db, err = openDB(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ledger.DB = db
	period, err := ledger.Status(7, 200, now)
	info, statErr := os.Stat(path)
	if err != nil || statErr != nil || info.Mode().Perm()&0077 != 0 || period.Spent != 100 || period.Remaining != 100 || period.Reserved != 0 {
		t.Fatal(period, err, statErr)
	}
}
