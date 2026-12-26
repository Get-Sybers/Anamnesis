package store

import (
	"encoding/json"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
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

// FuzzInsertEvents: whatever text, number and bag of evidence a row has, the
// store takes it and gives it back as it was, and so does the context table.
func FuzzInsertEvents(f *testing.F) {
	st, err := Open(":memory:")
	if err != nil {
		f.Fatal(err)
	}
	defer st.Close()
	st.db.SetMaxOpenConns(1) // a second connection would have a memory of its own
	f.Add("a.dll", "4", `{"Offset":18446738026414687584,"Path":"C:\\x"}`)
	f.Add("two\nlines, a NUL\x00 and \U0001F600", "18446738026414687584", `{}`)
	f.Add("2020-01-01T00:00:00Z", "-9223372036854775808", `{"a":[1,{"b":null}],"":true}`)
	f.Add("", "10.0", `null`)
	f.Add("NULL", "1e400", `{"n":1.50}`)
	f.Fuzz(func(t *testing.T, text, number, bag string) {
		decode := func(s string) (v any, ok bool) {
			dec := json.NewDecoder(strings.NewReader(s)) // as a collector's output is read
			dec.UseNumber()
			return v, dec.Decode(&v) == nil
		}
		text = strings.ToValidUTF8(text, "?") // all that JSON can say
		n, ok := decode(number)
		if _, isNumber := n.(json.Number); !ok || !isNumber {
			return
		}
		native, _ := decode(bag)
		if _, err := st.db.Exec("DELETE FROM module; DELETE FROM " + contextTable); err != nil {
			t.Fatal(err)
		}
		if _, err := st.InsertEvents([]car.Event{{
			"car_object": "module", "timestamp": text, "guid": text, "base_address": n, "module_path": native, "_native": native,
		}}); err != nil {
			t.Fatalf("InsertEvents: %v", err)
		}
		events, err := st.IterObject("module")
		if err != nil || len(events) != 1 {
			t.Fatalf("IterObject = %d events, %v", len(events), err)
		}
		ev := events[0]
		if ev["timestamp"] != text || ev["guid"] != text {
			t.Errorf("the text %q came back as %q and %q", text, ev["timestamp"], ev["guid"])
		}
		if got := ev["base_address"]; !sameNumber(got, n.(json.Number).String()) {
			t.Errorf("the number %v came back as %v (%T)", n, got, got)
		}
		if want, ok := native.(map[string]any); ok && !reflect.DeepEqual(ev["native"], want) {
			t.Errorf("the evidence %v came back as %v", want, ev["native"])
		}
		if times, err := st.IterTimeline(); err != nil || len(times) != 1 && text != "" {
			t.Errorf("IterTimeline = %d events, %v, the time is %q", len(times), err, text)
		}

		rec, _ := native.(car.Record)
		if err := st.InsertContext(text, text, []car.Record{rec}); err != nil {
			t.Fatalf("InsertContext: %v", err)
		}
		var image, record string
		if err := st.db.QueryRow("SELECT source_image, record FROM "+contextTable).Scan(&image, &record); err != nil {
			t.Fatal(err)
		}
		if got, _ := decode(record); image != text || rec != nil && !reflect.DeepEqual(got, native) {
			t.Errorf("the context %v of %q came back as %s of %q", rec, text, record, image)
		}
	})
}

// sameNumber reports whether what the store gives says the same number as the
// text: an integer exactly, one with a fraction or an exponent as its double.
func sameNumber(got any, text string) bool {
	switch v := got.(type) {
	case int64:
		n, err := strconv.ParseInt(text, 10, 64)
		return err == nil && n == v
	case float64:
		x, err := strconv.ParseFloat(text, 64)
		return err == nil && x == v && strings.ContainsAny(text, ".eE")
	}
	return got == text
}
