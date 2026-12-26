package value

import (
	"encoding/json"
	"math"
	"strconv"
	"strings"
	"testing"
)

// FuzzNumbers: a number of a record, however it is written, becomes the integer
// it says or none, never another one: rows are linked to their process by it.
func FuzzNumbers(f *testing.F) {
	for _, s := range []string{
		"4", "-4", "18446738026414687584", "10.0", "1e3", "-0.5", // JSON numbers
		"0xfffffa8001234560", "0x1F", "0042", "S-1-5-18", "", "-", // text
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		const limit = 1 << 63 // an int64 is below it, a uint64 below its double
		var v any
		dec := json.NewDecoder(strings.NewReader(s)) // as a record is read
		dec.UseNumber()
		_ = dec.Decode(&v)
		if n, ok := v.(json.Number); ok {
			exact, _ := n.Float64()
			if got, ok := Int(n); ok && float64(got) != math.Trunc(exact) || !ok && exact >= -limit && exact < limit {
				t.Errorf("Int(%s) = %d, %v", n, got, ok)
			}
			if got, ok := Uint(n); ok && float64(got) != math.Trunc(exact) || !ok && exact >= 0 && exact < 2*limit {
				t.Errorf("Uint(%s) = %d, %v", n, got, ok)
			}
			if got := Str(n); got != n.String() {
				t.Errorf("Str(%s) = %q", n, got)
			}
		}

		digits, base := s, 10
		if rest, ok := strings.CutPrefix(s, "0x"); ok {
			digits, base = rest, 16
		}
		if want, err := strconv.ParseUint(digits, base, 64); err == nil {
			if got, ok := Uint(s); !ok || got != want {
				t.Errorf("Uint(%q) = %d, %v, want %d", s, got, ok, want)
			}
			for _, v := range []any{s, want} {
				if got, ok := Int(v); ok != (want < limit) || ok && got != int64(want) {
					t.Errorf("Int(%#v) = %d, %v, want %d", v, got, ok, want)
				}
			}
		}
		if IsBlank(s) != (s == "" || s == "-") || Str(s) != s {
			t.Errorf("IsBlank(%q) = %v, Str = %q", s, IsBlank(s), Str(s))
		}
	})
}
