package enc

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/subtle"
)

const (
	protocol = "nakis/enc/1"
	tagSize  = 16
)

type transcript struct {
	h, ck []byte
}

func newTranscript(serverKey []byte) *transcript {
	h := sha256.Sum256(append([]byte(protocol), serverKey...))
	return &transcript{h: h[:], ck: h[:]}
}

func (t *transcript) absorb(b []byte) {
	h := sha256.New()
	h.Write(t.h)
	h.Write(b)
	t.h = h.Sum(nil)
}

func (t *transcript) mix(dh []byte) []byte {
	prk, _ := hkdf.Extract(sha256.New, dh, t.ck)
	t.ck, _ = hkdf.Expand(sha256.New, prk, "ck", 32)
	k, _ := hkdf.Expand(sha256.New, prk, "k", 32)
	return k
}

func (t *transcript) key(label string) []byte {
	k, _ := hkdf.Expand(sha256.New, t.ck, label, 32)
	return k
}

func xor(k []byte, label string, b []byte) {
	s := sha3.NewSHAKE256()
	s.Write([]byte(label))
	s.Write(k)
	ks := make([]byte, len(b))
	s.Read(ks)
	subtle.XORBytes(b, b, ks)
}

func (t *transcript) tag(k, b []byte) []byte {
	m := hmac.New(sha256.New, k)
	m.Write(t.h)
	m.Write(b)
	return m.Sum(nil)[:tagSize]
}
