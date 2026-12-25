package store

import (
	"path/filepath"
	"slices"
	"testing"

	"github.com/Get-Sybers/Anamnesis/internal/car"
	"github.com/Get-Sybers/Anamnesis/internal/carmodel"
)

func open(t *testing.T) *Store {
	t.Helper()
	st, err := Open(filepath.Join(t.TempDir(), "car.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return st
}

// columns returns a table's columns as SQLite has them.
func columns(t *testing.T, st *Store, table string) []string {
	t.Helper()
	rows, err := st.db.Query("SELECT name FROM pragma_table_info(?)", table)
	if err != nil {
		t.Fatalf("columns of %s: %v", table, err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatalf("columns of %s: %v", table, err)
		}
		out = append(out, name)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("columns of %s: %v", table, err)
	}
	return out
}

// Byakugan reads this store, so its shape is the model's: every object has a
// table, which starts with the model's key and header, goes on with the
// object's own properties in alphabetical order, and has no column twice.
func TestTheTablesAreTheModels(t *testing.T) {
	st := open(t)
	start := append([]string{carmodel.StoreKey()}, carmodel.StoreHeader()...)
	for _, obj := range carmodel.Objects() {
		got := columns(t, st, obj)
		if len(got) < len(start) || !slices.Equal(got[:len(start)], start) {
			t.Errorf("%s starts with %v, the model says %v", obj, got, start)
			continue
		}
		own := got[len(start):]
		if !slices.IsSorted(own) {
			t.Errorf("%s: its own properties are not in alphabetical order: %v", obj, own)
		}
		want := slices.DeleteFunc(slices.Clone(carmodel.Fields(obj)), func(f string) bool { return slices.Contains(start, f) })
		if !slices.Equal(own, want) {
			t.Errorf("%s has the properties %v, the model says %v", obj, own, want)
		}
	}
	if got, want := columns(t, st, contextTable), carmodel.StoreTable(contextTable); len(want) == 0 || !slices.Equal(got, want) {
		t.Errorf("%s has %v, the model says %v", contextTable, got, want)
	}
}

// What goes in comes out: the header, a property, the evidence bag, and a kernel
// address above the largest signed 64-bit number, which is stored as text.
func TestAnEventIsReadBackAsItWasWritten(t *testing.T) {
	st := open(t)
	const address = uint64(0xfffffa8001234560)
	n, err := st.InsertEvents([]car.Event{{
		"car_object": "module", "car_action": "load", "timestamp": "2020-01-01T00:00:00Z", "guid": "module-1",
		"owning_pid": 4, "owning_offset": address, "module_name": "a.dll", "_native": map[string]any{"Offset": 1},
	}})
	if err != nil || n != 1 {
		t.Fatalf("InsertEvents = %d, %v", n, err)
	}
	if err := st.InsertContext("IMG", "windows.info", []car.Record{{"Major": 10}}); err != nil {
		t.Fatalf("InsertContext: %v", err)
	}
	events, err := st.IterObject("module")
	if err != nil || len(events) != 1 {
		t.Fatalf("IterObject = %d events, %v", len(events), err)
	}
	ev := events[0]
	for column, want := range map[string]any{
		"car_object": "module", "car_action": "load", "guid": "module-1", "owning_pid": int64(4),
		"owning_offset": "18446738026414687584", "module_name": "a.dll", "parent_guid": nil,
	} {
		if ev[column] != want {
			t.Errorf("%s = %v (%T), want %v (%T)", column, ev[column], ev[column], want, want)
		}
	}
	if native, ok := ev["native"].(map[string]any); !ok || len(native) != 1 {
		t.Errorf("native = %v (%T), want the evidence bag back", ev["native"], ev["native"])
	}
	if _, has := ev[carmodel.StoreKey()]; has {
		t.Errorf("the row's own number (%s) came back as a value of the event", carmodel.StoreKey())
	}
	counts, err := st.Counts()
	if err != nil || len(counts) != 1 || counts["module"] != 1 {
		t.Errorf("Counts = %v, %v", counts, err)
	}
}
