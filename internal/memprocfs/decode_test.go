package memprocfs

import (
	"encoding/binary"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

// FuzzFileTimeToISO: a time out of the image is an RFC 3339 time of the same
// second, which whoever reads the store can parse, or it is none.
func FuzzFileTimeToISO(f *testing.F) {
	const toUnix, ticks = 11644473600, 10_000_000 // seconds from 1601 to 1970, and in a second
	for _, ft := range []uint64{0, 1, toUnix * ticks, 132223104300000000, 1<<63 - 1, 1<<64 - 1} {
		f.Add(ft)
	}
	f.Fuzz(func(t *testing.T, ft uint64) {
		s := fileTimeToISO(ft)
		if s == "" {
			if at := time.Unix(int64(ft/ticks)-toUnix, 0).UTC(); at.Year() >= 1970 && at.Year() <= 9999 {
				t.Errorf("%d is none, it is %v", ft, at)
			}
			return
		}
		at, err := time.Parse(time.RFC3339, s)
		if err != nil || uint64(at.Unix()+toUnix) != ft/ticks {
			t.Errorf("%d is %q, which is read as %v, %v", ft, s, at, err)
		}
	})
}

// The number is the image's, the name goes into a path: it has one shape or is none.
func TestControlSetName(t *testing.T) {
	dword := func(n uint32) []byte { return binary.LittleEndian.AppendUint32(nil, n) }
	for _, c := range []struct {
		kind uint32
		data []byte
		want string
	}{
		{4, dword(1), "ControlSet001"}, {4, dword(3), "ControlSet003"}, {4, dword(999), "ControlSet999"},
		{4, dword(0), ""}, {4, dword(1000), ""}, {4, dword(1<<32 - 1), ""},
		{4, []byte{1, 0, 0}, ""}, {4, []byte{1, 0, 0, 0, 0}, ""}, {4, nil, ""}, // no DWORD's length
		{3, dword(1), ""}, {11, dword(1), ""}, {1, []byte{'1', 0, 0, 0}, ""}, // no DWORD
	} {
		if got := controlSetName(c.kind, c.data); got != c.want {
			t.Errorf("type %d, % x: %q, want %q", c.kind, c.data, got, c.want)
		}
	}
}

func TestCurrentControlSet(t *testing.T) {
	system := []string{"ControlSet003", "Setup", "Select", "ControlSet001", "CurrentControlSet", `ControlSet000\..\..\SAM`, "ControlSet0001", "ControlSet00"}
	for _, c := range []struct {
		named string
		keys  []string
		want  string
	}{
		{"ControlSet003", system, "ControlSet003"},
		{"ControlSet002", system, "ControlSet001"}, // Select names one that is not there
		{"", system, "ControlSet001"},              // Select says nothing
		{"ControlSet002", nil, "ControlSet002"},    // the keys could not be read
		{"", []string{"Setup", "CurrentControlSet"}, ""},
	} {
		if got := currentControlSet(c.named, c.keys); got != c.want {
			t.Errorf("Select names %q, the keys are %q: %q, want %q", c.named, c.keys, got, c.want)
		}
	}
}

// FuzzRegData: registry data of any type and length is shown as what it is: a
// text in UTF-16 up to its NUL, a list with each of its texts, a DWORD as its
// number, and anything else byte for byte. As the number of a control set it gives
// the one shape of name, or none.
func FuzzRegData(f *testing.F) {
	utf16le := func(s string) (b []byte) {
		for _, unit := range utf16.Encode([]rune(s)) {
			b = binary.LittleEndian.AppendUint16(b, unit)
		}
		return b
	}
	f.Add(uint32(1), utf16le("C:\\S\u00fcd\\\U0001F600.exe\x00rest"))
	f.Add(uint32(2), append(utf16le("%TEMP%"), 'x')) // no NUL, and half a unit
	f.Add(uint32(7), utf16le("first\x00second\x00\x00"))
	f.Add(uint32(4), []byte{1, 0, 0, 0})
	f.Add(uint32(4), []byte{1, 2, 3, 4, 5})
	f.Add(uint32(4), []byte{1, 2})
	f.Add(uint32(3), []byte{0xDE, 0xAD})
	f.Fuzz(func(t *testing.T, kind uint32, data []byte) {
		units := make([]uint16, len(data)/2)
		for i := range units {
			units[i] = binary.LittleEndian.Uint16(data[2*i:])
		}
		texts := strings.Split(string(utf16.Decode(units)), "\x00")
		want := fmt.Sprintf("%x", data)
		switch {
		case kind == 1 || kind == 2:
			want = texts[0]
		case kind == 7:
			want = strings.Join(slices.DeleteFunc(texts, func(s string) bool { return s == "" }), "\n")
		case kind == 4 && len(data) >= 4:
			want = fmt.Sprint(binary.LittleEndian.Uint32(data))
		}
		if got := regData(kind, data); got != want {
			t.Errorf("type %d, % x: %q, want %q", kind, data, got, want)
		}
		if name := controlSetName(kind, data); name != "" && (!reControlSet.MatchString(name) || name == "ControlSet000") {
			t.Errorf("type %d, % x: the control set %q", kind, data, name)
		}
	})
}
