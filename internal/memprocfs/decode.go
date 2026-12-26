package memprocfs

import (
	"encoding/binary"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode/utf16"
)

// What the engine decodes by itself out of the image's bytes. None of it needs
// the vmm library, so it is not behind the build tag and every build tests it.

// fileTimeToISO converts a Windows FILETIME (100ns since 1601-01-01) to RFC3339
// UTC, or "" for the zero/sentinel value and for what RFC3339 has no year for:
// "never" (the largest FILETIME) would be a time in 30828 that nobody can parse.
func fileTimeToISO(ft uint64) string {
	if ft == 0 {
		return ""
	}
	const ftPerSec = 10000000
	const epochDiff = 11644473600 // seconds between 1601-01-01 and 1970-01-01
	secs := int64(ft/ftPerSec) - epochDiff
	nsec := int64(ft%ftPerSec) * 100
	t := time.Unix(secs, nsec).UTC()
	if t.Year() < 1970 || t.Year() > 9999 {
		return ""
	}
	return t.Format(time.RFC3339)
}

func regData(t uint32, data []byte) string {
	switch t {
	case 1, 2: // REG_SZ / REG_EXPAND_SZ
		text, _, _ := strings.Cut(utf16LE(data), "\x00")
		return text
	case 7: // REG_MULTI_SZ: every string, on a line each like the entries of an environment
		return strings.Join(strings.FieldsFunc(utf16LE(data), func(r rune) bool { return r == 0 }), "\n")
	case 4: // REG_DWORD (little-endian)
		if len(data) >= 4 {
			return fmt.Sprintf("%d", uint32(data[0])|uint32(data[1])<<8|uint32(data[2])<<16|uint32(data[3])<<24)
		}
	}
	return fmt.Sprintf("%x", data)
}

func utf16LE(b []byte) string {
	units := make([]uint16, len(b)/2)
	for i := range units {
		units[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
	}
	return string(utf16.Decode(units)) // a character beyond U+FFFF has two units
}

// controlSetName gives the control set that the value Current below HKLM\SYSTEM\Select
// numbers: ControlSet001 for 1. It becomes a part of a path, and it is the image that
// says it, so what is no DWORD from 1 to 999 names none.
func controlSetName(kind uint32, data []byte) string {
	if kind != 4 || len(data) != 4 { // REG_DWORD
		return ""
	}
	n := binary.LittleEndian.Uint32(data)
	if n < 1 || n > 999 {
		return ""
	}
	return fmt.Sprintf("ControlSet%03d", n)
}

// reControlSet is the one shape that the key of a control set has.
var reControlSet = regexp.MustCompile(`^ControlSet[0-9]{3}$`)

// currentControlSet picks the control set to read out of the keys below HKLM\SYSTEM: the
// one that Select names if it is there, or else the lowest that is. When there is none
// among the keys, they could not be read, and the name is all there is to go by.
func currentControlSet(named string, keys []string) string {
	lowest := named
	for _, key := range keys {
		switch {
		case !reControlSet.MatchString(key):
		case key == named:
			return key
		case lowest == named || key < lowest:
			lowest = key
		}
	}
	return lowest
}
