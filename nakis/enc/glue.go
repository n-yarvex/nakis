package enc

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/sha256"
)

const paddingRate = 0.1

func derive(uuid []byte, label string) (*ecdh.PrivateKey, error) {
	raw, err := hkdf.Key(sha256.New, uuid, nil, label, 32)
	if err != nil {
		return nil, err
	}
	return ecdh.X25519().NewPrivateKey(raw)
}

func pair(uuid []byte) (server, client *ecdh.PrivateKey, err error) {
	if server, err = derive(uuid, "nakis enc server"); err != nil {
		return nil, nil, err
	}
	if client, err = derive(uuid, "nakis enc client"); err != nil {
		return nil, nil, err
	}
	return server, client, nil
}

func ServerFor(uuid []byte) (*Server, error) {
	server, client, err := pair(uuid)
	if err != nil {
		return nil, err
	}
	cred, err := Credential(b64.EncodeToString(client.Bytes()))
	if err != nil {
		return nil, err
	}
	return NewServer(b64.EncodeToString(server.Bytes()), []string{cred}, paddingRate)
}

func ClientFor(uuid []byte) (*Client, error) {
	server, client, err := pair(uuid)
	if err != nil {
		return nil, err
	}
	return NewClient(b64.EncodeToString(server.PublicKey().Bytes()), b64.EncodeToString(client.Bytes()), paddingRate)
}
