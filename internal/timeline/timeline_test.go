package timeline

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/Get-Sybers/Anamnesis/internal/car"
)

// FuzzLoadJSONL: of any file, each line that is a JSON object is a record, up to
// the first line that is none, and a number keeps all of its digits. Written as
// a collector writes them, the records are read as the same ones again.
func FuzzLoadJSONL(f *testing.F) {
	f.Add([]byte(`{"Offset":18446738026414687584,"Name":"a","Ratio":1.50}` + "\n\n" + `{"Name":null,"List":[1,{"b":"\u00fc"}]}` + "\r\n"))
	f.Add([]byte("{}\nnull\n{\"cut")) // the tool was ended while it wrote
	f.Add([]byte("{} {}\n[1]\n{}\n"))
	path := filepath.Join(f.TempDir(), "plugin.jsonl")
	f.Fuzz(func(t *testing.T, raw []byte) {
		load := func(b []byte) []car.Record {
			if err := os.WriteFile(path, b, 0o644); err != nil {
				t.Fatal(err)
			}
			return LoadJSONL(path)
		}
		records := load(raw)
		var lines []car.Record
		for line := range bytes.Lines(raw) {
			if len(bytes.TrimSpace(line)) == 0 {
				continue
			}
			var r car.Record
			dec := json.NewDecoder(bytes.NewReader(line))
			dec.UseNumber()
			if !json.Valid(line) || dec.Decode(&r) != nil {
				break
			}
			lines = append(lines, r)
		}
		if len(records) < len(lines) || len(lines) > 0 && !reflect.DeepEqual(records[:len(lines)], lines) {
			t.Errorf("LoadJSONL = %v, the lines are %v", records, lines)
		}

		var again bytes.Buffer
		enc := json.NewEncoder(&again)
		for _, r := range records {
			if err := enc.Encode(r); err != nil {
				t.Fatalf("%v: %v", r, err)
			}
		}
		if got := load(again.Bytes()); !reflect.DeepEqual(got, records) {
			t.Errorf("the records %v are read as %v", records, got)
		}
	})
}
