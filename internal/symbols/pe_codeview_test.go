package symbols

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"regexp"
	"slices"
	"testing"
)

// buildDebugSection lays out, in one section based at baseRVA, an
// IMAGE_DEBUG_DIRECTORY entry (type 2, CODEVIEW) pointing at an RSDS record
// carrying the given raw GUID bytes and age. It returns a PEImage that reads
// from that section, exercising CodeView() without a full on-disk PE.
func buildDebugSection(t *testing.T, guid [16]byte, age uint32, rsdsMagic string) *PEImage {
	t.Helper()
	const baseRVA = 0x1000
	const dbgOff = 0x100 // debug dir within the section
	const rsdsOff = 0x200
	buf := make([]byte, 0x400)

	// IMAGE_DEBUG_DIRECTORY (28 bytes): Type at +12, SizeOfData at +16,
	// AddressOfRawData at +20.
	e := buf[dbgOff:]
	binary.LittleEndian.PutUint32(e[12:], 2) // CODEVIEW
	binary.LittleEndian.PutUint32(e[16:], 24)
	binary.LittleEndian.PutUint32(e[20:], baseRVA+rsdsOff)

	// RSDS record: magic, GUID[16], age[4].
	r := buf[rsdsOff:]
	copy(r[0:4], rsdsMagic)
	copy(r[4:20], guid[:])
	binary.LittleEndian.PutUint32(r[20:24], age)

	return &PEImage{
		sections:  []peSection{{va: baseRVA, size: uint32(len(buf)), data: buf}},
		debugRVA:  baseRVA + dbgOff,
		debugSize: 28,
	}
}

func TestCodeViewGUIDFormat(t *testing.T) {
	// Bytes chosen so the symbol-server string equals a value observed from a
	// real vmm run (FC57F1C8-41C2-C3F7 little-endian, 93D5… verbatim).
	guid := [16]byte{
		0xC8, 0xF1, 0x57, 0xFC, // Data1 LE -> FC57F1C8
		0xC2, 0x41, // Data2 LE -> 41C2
		0xF7, 0xC3, // Data3 LE -> C3F7
		0x93, 0xD5, 0x7A, 0xC1, 0x34, 0xDC, 0x0E, 0xFA, // Data4 verbatim
	}
	p := buildDebugSection(t, guid, 1, "RSDS")
	g, age, err := p.CodeView()
	if err != nil {
		t.Fatal(err)
	}
	if g != "FC57F1C841C2C3F793D57AC134DC0EFA" {
		t.Fatalf("guid = %q, want FC57F1C841C2C3F793D57AC134DC0EFA", g)
	}
	if age != 1 {
		t.Fatalf("age = %d, want 1", age)
	}
	// The formatted GUID must round-trip through the store filename unchanged
	// (the runtime key is exact-match on the lowered GUID).
	if fn := storeFileName(StoreKey{"ntoskrnl.exe", g, age}); fn != "ntoskrnl.exe-fc57f1c841c2c3f793d57ac134dc0efa-1.json" {
		t.Fatalf("store filename = %q", fn)
	}
}

func TestCodeViewRejectsNonRSDS(t *testing.T) {
	p := buildDebugSection(t, [16]byte{}, 1, "NB10")
	if _, _, err := p.CodeView(); err == nil {
		t.Fatal("a non-RSDS record must be rejected")
	}
	p2 := &PEImage{} // no debug directory
	if _, _, err := p2.CodeView(); err == nil {
		t.Fatal("absent debug directory must error")
	}
}

// An ordinal has two bytes, the place of its address in the table needs more.
func TestExportWithAHighOrdinal(t *testing.T) {
	const rva, functions, funcs, name, ords = 0x1000, 0x4001, 0x40, 0x28, 0x2C
	sec := make([]byte, funcs+4*functions)
	for off, v := range map[int]uint32{
		edNumberOfFunctions: functions, edNumberOfNames: 1, edAddressOfFunctions: rva + funcs, edAddressOfNames: rva + name, edAddressOfNameOrdinal: rva + ords,
		name: rva + 0x30, ords: functions - 1, 0x30: 'F',
		funcs: 0x111110, funcs + 4*(functions-1): 0x222220, // the first function and the last
	} {
		binary.LittleEndian.PutUint32(sec[off:], v)
	}
	p := &PEImage{exports: map[string]uint32{}, sections: []peSection{{va: rva, size: uint32(len(sec)), data: sec}}}
	if err := p.parseExports(rva, edSize); err != nil {
		t.Fatal(err)
	}
	if got := p.exports["F"]; got != 0x222220 {
		t.Errorf("F, the function %d, is at %#x, want 0x222220", functions-1, got)
	}
}

// kernelPE is a small ntoskrnl.exe: a section with an export directory of the
// given names, each for the code that reads a field at 0x440, and a CodeView
// record. The section is listed the given number of times.
func kernelPE(sections int, names ...string) []byte {
	const rva, fileOff, size = 0x1000, 0x200, 0x600
	le := binary.LittleEndian
	sec := make([]byte, size)
	code := []byte{0x48, 0x8B, 0x81, 0x40, 0x04, 0x00, 0x00, 0xC3} // mov rax,[rcx+0x440]; ret
	const funcs, nameTable, ords, codeOff, textOff = 0x40, 0x80, 0xC0, 0x100, 0x180
	text := textOff
	for i, name := range names {
		le.PutUint32(sec[funcs+4*i:], uint32(rva+codeOff+len(code)*i))
		copy(sec[codeOff+len(code)*i:], code)
		le.PutUint32(sec[nameTable+4*i:], uint32(rva+text))
		le.PutUint16(sec[ords+2*i:], uint16(i))
		text += copy(sec[text:], name) + 1
	}
	le.PutUint32(sec[edNumberOfFunctions:], uint32(len(names)))
	le.PutUint32(sec[edNumberOfNames:], uint32(len(names)))
	le.PutUint32(sec[edAddressOfFunctions:], rva+funcs)
	le.PutUint32(sec[edAddressOfNames:], rva+nameTable)
	le.PutUint32(sec[edAddressOfNameOrdinal:], rva+ords)

	const debug, record = 0x500, 0x540
	le.PutUint32(sec[debug+12:], 2) // CODEVIEW
	le.PutUint32(sec[debug+16:], 24)
	le.PutUint32(sec[debug+20:], rva+record)
	copy(sec[record:], "RSDS0123456789abcdef\x01")

	opt := pe.OptionalHeader64{Magic: 0x20b, ImageBase: 0x140000000, NumberOfRvaAndSizes: 16}
	opt.DataDirectory[0] = pe.DataDirectory{VirtualAddress: rva, Size: edSize}
	opt.DataDirectory[6] = pe.DataDirectory{VirtualAddress: rva + debug, Size: 28}
	var b bytes.Buffer
	b.WriteString("MZ")
	b.Write(make([]byte, 0x3a))
	b.Write([]byte{0x40, 0, 0, 0, 'P', 'E', 0, 0})
	header := pe.SectionHeader32{Name: [8]uint8{'.', 't', 'e', 'x', 't'}, VirtualSize: size, VirtualAddress: rva, SizeOfRawData: size, PointerToRawData: fileOff}
	for _, part := range []any{
		pe.FileHeader{Machine: pe.IMAGE_FILE_MACHINE_AMD64, NumberOfSections: uint16(sections), SizeOfOptionalHeader: uint16(binary.Size(opt))},
		opt, slices.Repeat([]pe.SectionHeader32{header}, sections),
	} {
		if err := binary.Write(&b, le, part); err != nil {
			panic(err)
		}
	}
	b.Write(make([]byte, fileOff-b.Len()))
	b.Write(sec)
	return b.Bytes()
}

// FuzzPEImage: any PE gives an image that holds no more than the file has, with
// the code of its exports and an identity a store file can be named by, or an
// error.
func FuzzPEImage(f *testing.F) {
	guidForm := regexp.MustCompile(`^[0-9A-F]{32}$`)
	f.Add(kernelPE(1, "PsGetProcessId", "PsGetProcessExitStatus", "ObGetObjectType"))
	f.Add(kernelPE(2, "PsGetProcessId"))
	f.Fuzz(func(t *testing.T, data []byte) {
		file, err := pe.NewFile(bytes.NewReader(data))
		if err != nil {
			return
		}
		img, err := newPEImage(file, int64(len(data)))
		if err != nil {
			if img != nil {
				t.Errorf("an image, and %v", err)
			}
			return
		}
		held := 0
		for _, s := range img.sections {
			held += len(s.data)
		}
		if held > len(data) {
			t.Errorf("%d bytes of sections from a file of %d", held, len(data))
		}
		for name, rva := range img.exports {
			if code, va, err := img.FunctionCode(name); err == nil && (len(code) == 0 || len(code) > codeWindow || va != img.imageBase+uint64(rva) || !bytes.Contains(data, code)) {
				t.Errorf("%q is %d bytes at %#x", name, len(code), va)
			}
		}
		if offsets, diags := RecoverOffsets(img, ProcessAccessors); len(offsets)+len(diags) != len(ProcessAccessors) {
			t.Errorf("%d offsets and %d diagnostics for %d accessors", len(offsets), len(diags), len(ProcessAccessors))
		}
		if guid, age, err := img.CodeView(); (err == nil) != guidForm.MatchString(guid) || err != nil && age != 0 {
			t.Errorf("CodeView = %q, %d, %v", guid, age, err)
		}
	})
}
