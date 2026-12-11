package main

import (
	"encoding/hex"
	"testing"
)

func TestProofVector(t *testing.T) {
	id, err := ParseUUID(testUUID)
	if err != nil {
		t.Fatal(err)
	}
	stamp, _ := hex.DecodeString("18e5917eb70d0000")
	nonce, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f")
	cases := []struct {
		binding []byte
		want    string
	}{
		{nil, "2dc9e2e4f909f7c31baafb12d3e7051b24abee112bbbbf05033f12b876e5921e"},
	}
	b := make([]byte, 32)
	for i := range b {
		b[i] = 0xa0 + byte(i)
	}
	cases = append(cases, struct {
		binding []byte
		want    string
	}{b, "09862ac857816c29057c084a9e823f7e290d4b08c17ac59d830b7080b6326997"})
	for i, c := range cases {
		got := hex.EncodeToString(proof(id, stamp, nonce, c.binding))
		if got != c.want {
			t.Fatalf("case %d: got %s want %s", i, got, c.want)
		}
	}
}
