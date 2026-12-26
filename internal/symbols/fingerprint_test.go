package symbols

import (
	"bytes"
	"testing"
)

func TestMatchSignatureMaskedHit(t *testing.T) {
	// A routine prologue with a wildcarded middle byte; the mask must let the
	// varying byte through while pinning the rest.
	text := []byte{
		0x00, 0x00, // leading noise
		0x48, 0x8B, 0x05, 0x11, 0x22, 0x33, 0x44, 0xC3, // mov rax,[rip+disp]; ret
	}
	sig := Signature{
		Name:    "R",
		Pattern: []byte{0x48, 0x8B, 0x05, 0x00, 0x00, 0x00, 0x00, 0xC3},
		Mask:    []byte{0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF}, // disp32 wildcarded
	}
	va, off, ok := MatchSignature(text, 0x1000, sig)
	if !ok || off != 2 || va != 0x1002 {
		t.Fatalf("match = (va=%#x off=%d ok=%v), want (0x1002, 2, true)", va, off, ok)
	}
}

func TestMatchSignatureMaskRejectsNearMiss(t *testing.T) {
	text := []byte{0x48, 0x8B, 0x06, 0x11, 0x22, 0x33, 0x44, 0xC3} // 0x8B 0x06, not 0x05
	sig := Signature{
		Pattern: []byte{0x48, 0x8B, 0x05, 0x00, 0x00, 0x00, 0x00, 0xC3},
		Mask:    []byte{0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF},
	}
	if _, _, ok := MatchSignature(text, 0x1000, sig); ok {
		t.Fatal("a pinned byte mismatch must not match")
	}
}

func TestRecoverGlobalByFingerprint(t *testing.T) {
	// mov rax,[rip+0x100]  (48 8B 05 00 01 00 00) — global at end-of-insn + disp.
	text := []byte{0x48, 0x8B, 0x05, 0x00, 0x01, 0x00, 0x00, 0xC3}
	sig := Signature{
		Name: "R", Global: "SomeGlobal",
		Pattern: []byte{0x48, 0x8B, 0x05},
		Mask:    []byte{0xFF, 0xFF, 0xFF},
	}
	va, ok := RecoverGlobalByFingerprint(text, 0x40000, sig)
	if !ok || va != 0x40000+7+0x100 {
		t.Fatalf("global VA = %#x, want %#x", va, 0x40000+7+0x100)
	}
}

func TestRecoverGlobalByFingerprintNoMatch(t *testing.T) {
	text := []byte{0x90, 0x90, 0x90, 0x90}
	sig := Signature{Pattern: []byte{0x48, 0x8B, 0x05}, Mask: []byte{0xFF, 0xFF, 0xFF}}
	if _, ok := RecoverGlobalByFingerprint(text, 0x1000, sig); ok {
		t.Fatal("absent routine must not yield a global")
	}
}

// FuzzBuildSignature: a signature finds the code it was built from again, there
// and in a build whose globals lie elsewhere, and names the same one of them.
func FuzzBuildSignature(f *testing.F) {
	cookie := []byte{0x0F, 0xB6, 0x05, 0x34, 0x12, 0x00, 0x00, 0xC3} // movzx eax,byte [rip+0x1234]; ret
	f.Add(cookie, true)
	f.Add(append([]byte{0x48, 0x8D, 0x0D, 0x00, 0x20, 0x00, 0x00}, cookie...), true) // lea rcx,[rip+0x2000] first
	f.Add(append([]byte{0x48, 0x8D, 0x0D, 0x00, 0x20, 0x00, 0x00}, cookie...), false)
	f.Add(append(bytes.Repeat([]byte{0xCC}, 70), cookie...), true) // symrec hands over 96 bytes
	f.Fuzz(func(t *testing.T, code []byte, byteOperand bool) {
		const va = 0x140001000
		if sig, ok := BuildSignature("R", "G", code, byteOperand); ok {
			for _, disp := range []byte{0, 0xFF} { // as built, and with every global moved
				moved := bytes.Clone(code)
				for _, h := range RIPTargetAll(sig.Pattern, va) {
					for i := h.At - 4; i < h.At; i++ {
						moved[i] ^= disp
					}
				}
				if _, off, found := MatchSignature(moved, va, sig); !found || off != 0 {
					t.Fatalf("the signature is found at %d (%v), it was built from the start", off, found)
				}
				want, _ := RecoverGlobalVA(codeAt{moved, va}, GlobalRef{Func: "R", Global: "G", ByteOperand: byteOperand})
				if got, ok := RecoverGlobalByFingerprint(moved, va, sig); !ok || got != want {
					t.Errorf("the signature names %#x (%v), the routine itself %#x", got, ok, want)
				}
			}
		}
		if sig, ok := BuildSignatureAround("R", "G", code, byteOperand); ok {
			if _, off, found := MatchSignature(code, va, sig); !found || off != 0 {
				t.Errorf("the signature of a window is found at %d (%v), not at its start", off, found)
			}
		}
	})
}
