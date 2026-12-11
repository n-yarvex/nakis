package enc

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
)

type UID [8]byte

func uidOf(priv *ecdh.PrivateKey) (u UID) {
	h := sha256.Sum256(priv.Bytes())
	copy(u[:], h[:])
	return u
}

var b64 = base64.RawURLEncoding

var errKey = errors.New("enc: malformed key")

func GenerateKey() (priv, pub string) {
	k, _ := ecdh.X25519().GenerateKey(rand.Reader)
	return b64.EncodeToString(k.Bytes()), b64.EncodeToString(k.PublicKey().Bytes())
}

func Credential(priv string) (string, error) {
	k, err := parsePrivate(priv)
	if err != nil {
		return "", err
	}
	u := uidOf(k)
	return b64.EncodeToString(append(u[:], k.PublicKey().Bytes()...)), nil
}

func PublicKey(priv string) (string, error) {
	k, err := parsePrivate(priv)
	if err != nil {
		return "", err
	}
	return b64.EncodeToString(k.PublicKey().Bytes()), nil
}

func parsePrivate(s string) (*ecdh.PrivateKey, error) {
	b, err := b64.DecodeString(s)
	if err != nil || len(b) != 32 {
		return nil, errKey
	}
	return ecdh.X25519().NewPrivateKey(b)
}

func parsePublic(s string) (*ecdh.PublicKey, error) {
	b, err := b64.DecodeString(s)
	if err != nil || len(b) != 32 {
		return nil, errKey
	}
	return ecdh.X25519().NewPublicKey(b)
}

func CredentialUID(cred string) (UID, error) {
	u, _, err := parseCredential(cred)
	return u, err
}

func parseCredential(s string) (UID, *ecdh.PublicKey, error) {
	var u UID
	b, err := b64.DecodeString(s)
	if err != nil || len(b) != 40 {
		return u, nil, errKey
	}
	copy(u[:], b)
	pub, err := ecdh.X25519().NewPublicKey(b[8:])
	return u, pub, err
}
