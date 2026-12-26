package symbols

import (
	"encoding/binary"
	"slices"
	"testing"
)

var procTag = [4]byte{'P', 'r', 'o', 'c'}

func TestPoolTagMatch(t *testing.T) {
	cases := []struct {
		name string
		b    []byte
		want bool
	}{
		{"exact", []byte("Proc"), true},
		{"protected bit set", []byte{'P', 'r', 'o', 'c' | 0x80}, true},
		{"wrong tag", []byte("Thre"), false},
		{"prefix only", []byte("Prod"), false},
		{"short buffer", []byte("Pro"), false},
	}
	for _, c := range cases {
		if got := PoolTagMatch(c.b, procTag); got != c.want {
			t.Errorf("%s: PoolTagMatch=%v, want %v", c.name, got, c.want)
		}
	}
	// The mask applies to the wanted tag too.
	if !PoolTagMatch([]byte("Proc"), [4]byte{'P', 'r', 'o', 'c' | 0x80}) {
		t.Error("protected bit in the wanted tag must be masked")
	}
}

// header writes a Proc pool header at a chunk-aligned offset.
func header(buf []byte, off int, tag []byte) {
	binary.LittleEndian.PutUint32(buf[off:], 0x04020001) // arbitrary bitfields
	copy(buf[off+4:], tag)
}

func TestScanPoolTag(t *testing.T) {
	buf := make([]byte, 0x400)
	header(buf, 0x040, []byte("Proc"))
	header(buf, 0x100, []byte{'P', 'r', 'o', 'c' | 0x80}) // protected
	header(buf, 0x200, []byte("Thre"))                    // different tag
	copy(buf[0x151:], "Process")                          // text decoy, unaligned
	copy(buf[0x300:], "Proc")                             // aligned but at +0, not a tag position
	header(buf, 0x3f0, []byte("Proc"))                    // last possible chunk

	got := ScanPoolTag(buf, procTag)
	want := []int{0x040, 0x100, 0x3f0}
	if len(got) != len(want) {
		t.Fatalf("hits=%#v, want %#v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("hits=%#v, want %#v", got, want)
		}
	}
}

func TestScanPoolTagTruncatedTail(t *testing.T) {
	// Tag bytes begin in-buffer but the 4th byte is cut off: no hit, no panic.
	buf := make([]byte, 0x17)
	copy(buf[0x14:], "Pro")
	if got := ScanPoolTag(buf, procTag); len(got) != 0 {
		t.Fatalf("hits=%#v, want none", got)
	}
}

func TestPoolBackScanDelta(t *testing.T) {
	const endVA = 0x1000
	window := make([]byte, 0x200) // covers [0xe00, 0x1000)
	header(window, 0x1a0, []byte("Proc"))
	d, ok := PoolBackScanDelta(window, endVA, procTag)
	if !ok || d != 0x60 {
		t.Fatalf("delta=%#x ok=%v, want 0x60 true", d, ok)
	}
	// Two headers: the nearest (largest offset) wins.
	header(window, 0x1e0, []byte{'P', 'r', 'o', 'c' | 0x80})
	d, ok = PoolBackScanDelta(window, endVA, procTag)
	if !ok || d != 0x20 {
		t.Fatalf("delta=%#x ok=%v, want 0x20 true", d, ok)
	}
}

func TestPoolBackScanDeltaMisses(t *testing.T) {
	if _, ok := PoolBackScanDelta(make([]byte, 0x100), 0x1000, procTag); ok {
		t.Error("empty window must not match")
	}
	// endVA smaller than the window would place its start before VA 0: the
	// subtraction must fail closed instead of wrapping.
	under := make([]byte, 0x200)
	header(under, 0x1e0, []byte("Proc"))
	if _, ok := PoolBackScanDelta(under, 0x100, procTag); ok {
		t.Error("endVA < len(window) must fail closed, not wrap")
	}
	if _, ok := PoolBackScanDelta(nil, 0x1000, procTag); ok {
		t.Error("nil window must fail closed")
	}
	// A header that would need bytes past the window end is out of reach.
	window := make([]byte, 0x20)
	copy(window[0x18:], "Proc") // tag at +0x14 of a header starting at 0x10... not aligned as tag
	if _, ok := PoolBackScanDelta(window, 0x1000, procTag); ok {
		t.Error("unaligned tag must not match")
	}
}

func TestPoolBackScanDeltaUnalignedStart(t *testing.T) {
	// endVA aligned, window length not a multiple of the chunk size: the scan
	// must still test only chunk-aligned VAs.
	const endVA = 0x1000
	window := make([]byte, 0x1f8) // starts at 0xe08, first aligned VA 0xe10
	// Header at VA 0xf90 = window offset 0x188.
	header(window, 0x188, []byte("Proc"))
	d, ok := PoolBackScanDelta(window, endVA, procTag)
	if !ok || d != 0x70 {
		t.Fatalf("delta=%#x ok=%v, want 0x70 true", d, ok)
	}
}

func TestPlanPoolSweepMergesAndCovers(t *testing.T) {
	vas := []uint64{0x1000_0000, 0x1000_2000, 0x9000_0000}
	ranges, truncated := PlanPoolSweep(vas, 0x1000, 0x10000, 1<<40)
	if truncated {
		t.Fatal("unexpected truncation")
	}
	if len(ranges) != 2 {
		t.Fatalf("ranges=%#v, want 2 merged ranges", ranges)
	}
	for _, va := range vas {
		covered := false
		for _, r := range ranges {
			if va >= r.Start && va < r.End {
				covered = true
			}
		}
		if !covered {
			t.Errorf("va %#x not covered by %#v", va, ranges)
		}
	}
	for i := 1; i < len(ranges); i++ {
		if ranges[i].Start <= ranges[i-1].End {
			t.Errorf("ranges overlap or are unsorted: %#v", ranges)
		}
	}
}

func TestPlanPoolSweepShrinksToCap(t *testing.T) {
	// Two far-apart addresses with a huge margin: the plan must self-shrink
	// under the cap without dropping coverage.
	vas := []uint64{0x1000_0000, 0x9000_0000}
	ranges, truncated := PlanPoolSweep(vas, 1<<30, 1<<20, 1<<24)
	if truncated {
		t.Fatal("shrinking should have avoided truncation")
	}
	var total uint64
	for _, r := range ranges {
		total += r.End - r.Start
	}
	if total > 1<<24 {
		t.Fatalf("total %#x exceeds cap", total)
	}
	for _, va := range vas {
		covered := false
		for _, r := range ranges {
			if va >= r.Start && va < r.End {
				covered = true
			}
		}
		if !covered {
			t.Errorf("va %#x lost by shrinking", va)
		}
	}
}

func TestPlanPoolSweepEmpty(t *testing.T) {
	if ranges, truncated := PlanPoolSweep(nil, 1, 1, 1); ranges != nil || truncated {
		t.Fatalf("empty input: got %#v %v", ranges, truncated)
	}
}

func TestPlanPoolSweepUnderflowClamp(t *testing.T) {
	ranges, _ := PlanPoolSweep([]uint64{0x100}, 0x1000, 0, 1<<20)
	if len(ranges) != 1 || ranges[0].Start != 0 {
		t.Fatalf("underflowed start must clamp to 0: %#v", ranges)
	}
}

func TestSubtractRanges(t *testing.T) {
	a := []VARange{{0x100, 0x500}, {0x800, 0x900}, {0xa00, 0xb00}}
	b := []VARange{{0x0, 0x150}, {0x200, 0x300}, {0x480, 0x850}, {0xa00, 0xb00}}
	got := SubtractRanges(a, b)
	want := []VARange{{0x150, 0x200}, {0x300, 0x480}, {0x850, 0x900}}
	if len(got) != len(want) {
		t.Fatalf("got %#v, want %#v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %#v, want %#v", got, want)
		}
	}
	if r := SubtractRanges(a, nil); len(r) != len(a) {
		t.Fatalf("subtracting nothing must keep a: %#v", r)
	}
	if r := SubtractRanges(nil, b); r != nil {
		t.Fatalf("empty a must stay empty: %#v", r)
	}
	if r := SubtractRanges(a, a); r != nil {
		t.Fatalf("a-a must be empty: %#v", r)
	}
}

// FuzzScanPoolTag: in any memory the scan finds every chunk-aligned header with
// the tag and no other place, and the back-scan finds the last of them.
func FuzzScanPoolTag(f *testing.F) {
	buf := make([]byte, 0x60)
	header(buf, 0x10, []byte("Proc"))
	header(buf, 0x40, []byte{'P', 'r', 'o', 'c' | 0x80})
	copy(buf[0x31:], "Process")
	proc := binary.LittleEndian.Uint32(procTag[:])
	f.Add(buf, proc, uint64(0xffffd80b12340060))
	f.Add(buf, proc, uint64(0xffffd80b12340068)) // the memory starts inside a chunk
	f.Add([]byte("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"), binary.LittleEndian.Uint32([]byte("aaaa")), uint64(0x20))
	f.Fuzz(func(t *testing.T, buf []byte, packed uint32, endVA uint64) {
		tag := [4]byte(binary.LittleEndian.AppendUint32(nil, packed))
		// every header that ends at endVA or before, where the memory starts at startVA
		headers := func(startVA uint64) (at []int) {
			for off := 0; off+8 <= len(buf); off++ {
				if (startVA+uint64(off))%PoolChunkAlign == 0 && PoolTagMatch(buf[off+4:], tag) {
					at = append(at, off)
				}
			}
			return at
		}
		if got, want := ScanPoolTag(buf, tag), headers(0); !slices.Equal(got, want) {
			t.Errorf("ScanPoolTag = %#x, the headers are at %#x", got, want)
		}

		delta, ok := PoolBackScanDelta(buf, endVA, tag)
		if endVA < uint64(len(buf)) || len(buf) == 0 {
			if ok {
				t.Errorf("a header %#x before %#x, in memory that starts below 0", delta, endVA)
			}
			return
		}
		whole := slices.DeleteFunc(headers(endVA-uint64(len(buf))), func(off int) bool { return off+PoolHeaderSize > len(buf) })
		if ok != (len(whole) > 0) || ok && delta != uint64(len(buf)-whole[len(whole)-1]) {
			t.Errorf("PoolBackScanDelta = %#x (%v) before the end %#x, the headers are at %#x", delta, ok, len(buf), whole)
		}
	})
}

// FuzzPlanPoolSweep: wherever the image has its processes, the plan is sorted,
// disjoint, chunk-aligned and within the cap, it covers each of them unless it
// says it was cut short, and the second pass takes up exactly what the first left.
func FuzzPlanPoolSweep(f *testing.F) {
	addresses := func(vas ...uint64) (b []byte) {
		for _, va := range vas {
			b = binary.LittleEndian.AppendUint64(b, va)
		}
		return b
	}
	// the engine's own margins, gaps and cap, for its core and its outer pass
	f.Add(addresses(0xffffd80b12340060, 0xffffd80b12390060, 0xffffd80bf2340060), uint32(1<<20), uint32(8<<20), uint64(8<<30))
	f.Add(addresses(0xffffd80b12340060, 0xffffd80b12390060, 0xffffd80bf2340060), uint32(64<<20), uint32(256<<20), uint64(8<<30))
	f.Add(addresses(0xfffffffff0000060, 0xfffffffff0002060), uint32(64<<20), uint32(256<<20), uint64(8<<30)) // at the top of memory
	f.Add(addresses(0x1000, 0x90000000), uint32(1<<30), uint32(1<<20), uint64(1<<24))                        // shrinks
	f.Add(addresses(0x1000, 0x2000, 0x3000), uint32(0), uint32(0), uint64(0x20))                             // is cut short
	f.Fuzz(func(t *testing.T, raw []byte, margin, mergeGap uint32, totalCap uint64) {
		var vas []uint64
		for ; len(raw) >= 8 && len(vas) < 256; raw = raw[8:] {
			// none in the last chunk of memory: an allocation's body comes after its header
			if va := binary.LittleEndian.Uint64(raw); va < ^uint64(PoolChunkAlign-1) {
				vas = append(vas, va)
			}
		}
		covers := func(ranges []VARange, va uint64) bool {
			return slices.ContainsFunc(ranges, func(r VARange) bool { return va >= r.Start && va < r.End })
		}
		plan := func(margin, mergeGap uint32) ([]VARange, bool) {
			ranges, truncated := PlanPoolSweep(vas, uint64(margin), uint64(mergeGap), totalCap)
			var total uint64
			for i, r := range ranges {
				if r.Start >= r.End || r.Start%PoolChunkAlign != 0 || r.End%PoolChunkAlign != 0 {
					t.Errorf("the range %#x is empty or not chunk-aligned", r)
				}
				if i > 0 && r.Start <= ranges[i-1].End {
					t.Errorf("the range %#x starts inside or at the end of the one before, %#x", r, ranges[i-1])
				}
				total += r.End - r.Start
			}
			if total > totalCap {
				t.Errorf("%#x bytes planned, the cap is %#x", total, totalCap)
			}
			for _, va := range vas {
				if !truncated && !covers(ranges, va) {
					t.Errorf("%#x is in no range of %#x", va, ranges)
				}
			}
			return ranges, truncated
		}
		core, _ := plan(margin/64, mergeGap/32)
		full, _ := plan(margin, mergeGap)
		outer := SubtractRanges(full, core)
		for i, r := range outer {
			if r.Start >= r.End || i > 0 && r.Start < outer[i-1].End {
				t.Errorf("the range %#x is empty or overlaps the one before: %#x", r, outer)
			}
		}
		// each border of a range is where the answer to "is it swept?" can change
		for _, ranges := range [][]VARange{full, core, outer} {
			for _, r := range ranges {
				for _, va := range []uint64{r.Start - 1, r.Start, r.End - 1, r.End} {
					if got, want := covers(outer, va), covers(full, va) && !covers(core, va); got != want {
						t.Errorf("%#x: in the second pass %v, want %v (full %#x, core %#x)", va, got, want, full, core)
					}
				}
			}
		}
	})
}
