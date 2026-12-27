package ssh

import (
    "io"
    "fmt"
    "errors"
    "crypto"
    "crypto/elliptic"
    "encoding/pem"

    "golang.org/x/crypto/ssh"

    "github.com/deatil/go-cryptobin/pkcs8"
    "github.com/deatil/go-cryptobin/gm/sm2"
)

func init() {
    AddPubKeyParser(KeyAlgoSM2, parseSM2)
	AddNewPublicKeyFunc(GetStructName(&sm2.PublicKey{}), func(k any) (ssh.PublicKey, error) {
		if kk, ok := k.(*sm2.PublicKey); ok {
			return NewSM2PublicKey(kk), nil
		}

		return nil, errors.New("invalid public key type")
	})
	AddNewSignerFromKeyFunc(GetStructName(&sm2.PrivateKey{}), func(k any) (ssh.Signer, error) {
		if kk, ok := k.(*sm2.PrivateKey); ok {
			return NewSM2PrivateKey(kk), nil
		}

		return nil, errors.New("invalid private key type")
	})
	AddParseRawPrivateKeyFunc(ParseSM2RawPrivateKey)
	AddNParseRawPrivateKeyWithPassphraseFunc(ParseSM2RawPrivateKeyWithPassphrase)
}

func NewSM2PublicKey(key *sm2.PublicKey) ssh.PublicKey {
    return (*sm2PublicKey)(key)
}

type sm2PublicKey sm2.PublicKey

func (r *sm2PublicKey) Type() string {
    return KeyAlgoSM2
}

func parseSM2(in []byte) (out ssh.PublicKey, rest []byte, err error) {
    var w struct {
        Pub  []byte
        Rest []byte `ssh:"rest"`
    }
    if err := ssh.Unmarshal(in, &w); err != nil {
        return nil, nil, err
    }

    curve := sm2.P256()

    X, Y := elliptic.Unmarshal(curve, w.Pub)
    if X == nil || Y == nil {
        return nil, nil, errors.New("error decoding key: failed to unmarshal public key")
    }

    key := &sm2PublicKey{
        Curve: curve,
        X:     X,
        Y:     Y,
    }

    return key, w.Rest, nil
}

func (r *sm2PublicKey) Marshal() []byte {
    keyType := KeyAlgoSM2

    pub := elliptic.Marshal(r.Curve, r.X, r.Y)

    wirekey := struct {
        KeyType string
        Pub     []byte
    }{
        keyType, pub,
    }

    return ssh.Marshal(&wirekey)
}

func (r *sm2PublicKey) Verify(data []byte, sig *ssh.Signature) error {
    pubkey := (*sm2.PublicKey)(r)

    if !pubkey.Verify(data, sig.Blob, nil) {
        return fmt.Errorf("ssh: signature verify fail")
    }

    return nil
}

func (r *sm2PublicKey) CryptoPublicKey() crypto.PublicKey {
    return (*sm2.PublicKey)(r)
}

func NewSM2PrivateKey(key *sm2.PrivateKey) ssh.Signer {
    return &sm2PrivateKey{key}
}

type sm2PrivateKey struct {
    *sm2.PrivateKey
}

func (k *sm2PrivateKey) PublicKey() ssh.PublicKey {
    return (*sm2PublicKey)(&k.PrivateKey.PublicKey)
}

func (k *sm2PrivateKey) Sign(rand io.Reader, data []byte) (*ssh.Signature, error) {
    return k.SignWithAlgorithm(rand, data, k.PublicKey().Type())
}

func (k *sm2PrivateKey) Algorithms() []string {
	return []string{k.PublicKey().Type()}
}

func (k *sm2PrivateKey) SignWithAlgorithm(rand io.Reader, data []byte, algorithm string) (*ssh.Signature, error) {
    if algorithm != "" && algorithm != k.PublicKey().Type() {
        return nil, fmt.Errorf("ssh: unsupported signature algorithm %s", algorithm)
    }

    sig, err := k.PrivateKey.Sign(rand, data, nil)
    if err != nil {
        return nil, err
    }

    return &ssh.Signature{
        Format: k.PublicKey().Type(),
        Blob:   sig,
    }, nil
}

func ParseSM2RawPrivateKey(pemBytes []byte) (any, error) {
    block, _ := pem.Decode(pemBytes)
    if block == nil {
        return nil, errors.New("ssh: no key found")
    }

    if encryptedBlock(block) {
        return nil, errors.New("ssh: this private key is passphrase protected")
    }

    switch block.Type {
        case "PRIVATE KEY":
            return ParseSM2PrivateKeyFromPem(block.Bytes, nil)
        case "OPENSSH PRIVATE KEY":
            key, _, err := ParseOpenSSHPrivateKey(block.Bytes)

            return key, err
        default:
            return nil, fmt.Errorf("ssh: unsupported key type %q", block.Type)
    }
}

func ParseSM2RawPrivateKeyWithPassphrase(pemBytes, passphrase []byte) (any, error) {
    block, _ := pem.Decode(pemBytes)
    if block == nil {
        return nil, errors.New("ssh: no key found")
    }

    if block.Type == "OPENSSH PRIVATE KEY" {
        key, _, err := ParseOpenSSHPrivateKeyWithPassword(block.Bytes, passphrase)

        return key, err
    }

    if !encryptedBlock(block) {
        return nil, errors.New("ssh: not an encrypted key")
    }

    key, err := ParseSM2PrivateKeyFromPem(block.Bytes, passphrase)
    if err != nil {
        return nil, fmt.Errorf("ssh: cannot decode encrypted private keys: %v", err)
    }

    return key, nil
}

func ParseSM2PrivateKeyFromPem(privateKeyPem []byte, pwd []byte) (*sm2.PrivateKey, error) {
    var block *pem.Block

    block, _ = pem.Decode(privateKeyPem)
    if block == nil {
        return nil, errors.New("failed to decode private key")
    }

    if pwd == nil {
        priv, err := sm2.ParsePrivateKey(block.Bytes)

        return priv, err
    }

    blockDecrypted, err := pkcs8.DecryptPEMBlock(block, pwd)
    if err != nil {
        return nil, errors.New("failed to decode private key")
    }

    priv, err := sm2.ParsePrivateKey(blockDecrypted)

    return priv, err
}

