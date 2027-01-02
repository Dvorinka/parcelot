package secrets

import "testing"

func TestRotateCipher(t *testing.T) {
	oldC, err := New([]byte("00000000000000000000000000000001"))
	if err != nil {
		t.Fatal(err)
	}
	newC, err := New([]byte("99999999999999999999999999999992"))
	if err != nil {
		t.Fatal(err)
	}
	ct, nonce, err := oldC.Encrypt("super-secret-value")
	if err != nil {
		t.Fatal(err)
	}
	nct, nnonce, err := RotateCipher(oldC, newC, ct, nonce)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := newC.Decrypt(nct, nnonce)
	if err != nil || plain != "super-secret-value" {
		t.Fatalf("new cipher failed: %q %v", plain, err)
	}
	if _, err := oldC.Decrypt(nct, nnonce); err == nil {
		t.Fatal("expected old cipher to fail decrypting rotated blob")
	}
}
