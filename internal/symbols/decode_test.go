package symbols

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestAccessorDisplacement(t *testing.T) {
	cases := []struct {
		name string
		code []byte
		want int32
		ok   bool
	}{
		// mov rax,[rcx+0x440]; ret   — the PsGetProcessId shape.
		{"mov disp32", []byte{0x48, 0x8B, 0x81, 0x40, 0x04, 0x00, 0x00, 0xC3}, 0x440, true},
		// mov rax,[rcx+0x28]; ret     — disp8 form.
		{"mov disp8", []byte{0x48, 0x8B, 0x41, 0x28, 0xC3}, 0x28, true},
		// lea rax,[rcx+0x5a8]; ret    — PsGetProcessImageFileName shape.
		{"lea disp32", []byte{0x48, 0x8D, 0x81, 0xA8, 0x05, 0x00, 0x00, 0xC3}, 0x5A8, true},
		// movzx eax,byte [rcx+0x87a]  — byte field, no REX.
		{"movzx disp32", []byte{0x0F, 0xB6, 0x81, 0x7A, 0x08, 0x00, 0x00, 0xC3}, 0x87A, true},
		// endbr64 then mov rax,[rcx+0x448].
		{"endbr64 prologue", []byte{0xF3, 0x0F, 0x1E, 0xFA, 0x48, 0x8B, 0x81, 0x48, 0x04, 0x00, 0x00, 0xC3}, 0x448, true},
		// mov edi,edi hot-patch pad then mov rax,[rcx+0x30].
		{"movedi pad", []byte{0x8B, 0xFF, 0x48, 0x8B, 0x41, 0x30, 0xC3}, 0x30, true},
		// mov rax,[rcx]  — field at offset 0 (mod==00).
		{"offset zero", []byte{0x48, 0x8B, 0x01, 0xC3}, 0, true},
		// [rdx+0x10] — second-argument base is accepted too.
		{"rdx base", []byte{0x48, 0x8B, 0x42, 0x10, 0xC3}, 0x10, true},
		// bare ret — not a memory op.
		{"ret only", []byte{0xC3}, 0, false},
		// xor eax,eax; ret — computed getter, not a field read.
		{"xor eax", []byte{0x33, 0xC0, 0xC3}, 0, false},
		// RIP-relative operand must not be read as a struct offset.
		{"rip relative rejected", []byte{0x48, 0x8B, 0x05, 0x00, 0x00, 0x00, 0x00, 0xC3}, 0, false},
	}
	for _, c := range cases {
		got, ok := AccessorDisplacement(c.code)
		if ok != c.ok || (ok && got != c.want) {
			t.Errorf("%s: got (%#x, %v), want (%#x, %v)", c.name, got, ok, c.want, c.ok)
		}
	}
}

func TestRIPTarget(t *testing.T) {
	// lea rcx,[rip+0x1234] at VA 0xFFFFF80001000000.
	// 48 8D 0D 34 12 00 00  (length 7) => target = VA + 7 + 0x1234.
	code := []byte{0x48, 0x8D, 0x0D, 0x34, 0x12, 0x00, 0x00, 0xC3}
	va := uint64(0xFFFFF80001000000)

	target, at, ok := RIPTarget(code, va)
	if !ok {
		t.Fatal("expected a RIP-relative match")
	}
	if want := va + 7 + 0x1234; target != want {
		t.Errorf("target = %#x, want %#x", target, want)
	}
	if at != 7 {
		t.Errorf("at = %d, want 7", at)
	}
}

func TestRIPTargetNegativeDisplacement(t *testing.T) {
	// mov rax,[rip-0x20] at VA 0x140001000.
	// 48 8B 05 E0 FF FF FF (length 7) => target = VA + 7 - 0x20.
	code := []byte{0x48, 0x8B, 0x05, 0xE0, 0xFF, 0xFF, 0xFF, 0xC3}
	va := uint64(0x140001000)

	target, _, ok := RIPTarget(code, va)
	if !ok {
		t.Fatal("expected a RIP-relative match")
	}
	if want := va + 7 - 0x20; target != want {
		t.Errorf("target = %#x, want %#x", target, want)
	}
}

func TestRIPTargetNoMatch(t *testing.T) {
	// A plain [rcx+disp] read has no RIP-relative operand.
	if _, _, ok := RIPTarget([]byte{0x48, 0x8B, 0x81, 0x00, 0x01, 0x00, 0x00, 0xC3}, 0x1000); ok {
		t.Error("did not expect a RIP-relative match")
	}
}

// FuzzDecodeCode: whatever bytes the image has for a routine, an offset or an
// address is one the code names, and never one that lies outside it.
func FuzzDecodeCode(f *testing.F) {
	for _, code := range [][]byte{
		// mov rax,[rcx+0x440]; ret
		{0x48, 0x8B, 0x81, 0x40, 0x04, 0x00, 0x00, 0xC3},
		// mov rax,[rcx+0x28]; ret
		{0x48, 0x8B, 0x41, 0x28, 0xC3},
		// endbr64; mov edi,edi; movzx eax,byte [rdx+0x87a]
		{0xF3, 0x0F, 0x1E, 0xFA, 0x8B, 0xFF, 0x0F, 0xB6, 0x82, 0x7A, 0x08, 0x00, 0x00},
		// mov rax,[rsp+0x10]: a SIB byte
		{0x48, 0x8B, 0x84, 0x24, 0x10, 0x00, 0x00, 0x00, 0xC3},
		// lea rcx,[rip+0x1234]; mov al,[rip-0x20]; movzx eax,word [rip+4]
		{0x48, 0x8D, 0x0D, 0x34, 0x12, 0x00, 0x00, 0x8A, 0x05, 0xE0, 0xFF, 0xFF, 0xFF, 0x0F, 0xB7, 0x05, 0x04, 0x00, 0x00, 0x00},
	} {
		f.Add(code, uint64(0xFFFFF80001000000))
	}
	f.Fuzz(func(t *testing.T, code []byte, va uint64) {
		if disp, ok := AccessorDisplacement(code); ok {
			wide := binary.LittleEndian.AppendUint32(nil, uint32(disp))
			if narrow := []byte{byte(disp)}; disp != 0 && !bytes.Contains(code, wide) && (int32(int8(disp)) != disp || !bytes.Contains(code, narrow)) {
				t.Errorf("the offset %#x is nowhere in the code", disp)
			}
			if more, ok := AccessorDisplacement(append(bytes.Clone(code), 0xC3)); !ok || more != disp {
				t.Errorf("the offset is %#x, with a ret behind it %#x (%v)", disp, more, ok)
			}
		}
		hits, end := RIPTargetAll(code, va), 0
		for _, h := range hits {
			if h.At < end+6 || h.At > len(code) { // opcode, ModRM and disp32 are six bytes
				t.Fatalf("a reference ends at %d, the one before at %d, the code at %d", h.At, end, len(code))
			}
			end = h.At
			if want := va + uint64(end) + uint64(int64(int32(binary.LittleEndian.Uint32(code[end-4:])))); h.Target != want {
				t.Errorf("the reference that ends at %d names %#x, its displacement %#x", end, h.Target, want)
			}
		}
		// the first alone is the first of all, but for the one opcode it does not know
		if target, at, ok := RIPTarget(code, va); !bytes.Contains(code, []byte{0x8A}) &&
			(ok != (len(hits) > 0) || ok && (target != hits[0].Target || at != hits[0].At)) {
			t.Errorf("RIPTarget = %#x, %d, %v; of all: %+v", target, at, ok, hits)
		}
	})
}
