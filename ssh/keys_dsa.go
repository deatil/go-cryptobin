package ssh

import (
	"io"
	"fmt"
	"errors"
	"crypto"
	"crypto/dsa"
	"crypto/x509"
	"encoding/pem"
	"math/big"

	"golang.org/x/crypto/ssh"

	"github.com/deatil/go-cryptobin/pkcs8"
)

func init() {
	AddPubKeyParser(KeyAlgoDSA, parseDSA)
	AddNewPublicKeyFunc(GetStructName(&dsa.PublicKey{}), func(k any) (ssh.PublicKey, error) {
		if kk, ok := k.(*dsa.PublicKey); ok {
			return NewDSAPublicKey(kk), nil
		}

		return nil, errors.New("invalid public key type")
	})
	AddNewSignerFromKeyFunc(GetStructName(&dsa.PrivateKey{}), func(k any) (ssh.Signer, error) {
		if kk, ok := k.(*dsa.PrivateKey); ok {
			return NewDSAPrivateKey(kk), nil
		}

		return nil, errors.New("invalid private key type")
	})
	AddParseRawPrivateKeyFunc(ParseDSARawPrivateKey)
	AddNParseRawPrivateKeyWithPassphraseFunc(ParseDSARawPrivateKeyWithPassphrase)
}

func NewDSAPublicKey(key *dsa.PublicKey) ssh.PublicKey {
	return (*dsaPublicKey)(key)
}

type dsaPublicKey dsa.PublicKey

func (r *dsaPublicKey) Type() string {
	return KeyAlgoDSA
}

func checkDSAParams(param *dsa.Parameters) error {
	// SSH specifies FIPS 186-2, which only provided a single size
	// (1024 bits) DSA key. FIPS 186-3 allows for larger key
	// sizes, which would confuse SSH.
	if l := param.P.BitLen(); l != 1024 {
		return fmt.Errorf("ssh: unsupported DSA key size %d", l)
	}

	// FIPS 186-2 specifies that Q must be exactly 160 bits. We must enforce
	// this to prevent DoS attacks where an attacker sends a huge Q which makes
	// verification slow.
	if l := param.Q.BitLen(); l != 160 {
		return fmt.Errorf("ssh: unsupported DSA sub-prime size %d", l)
	}

	// The generator G is an element of the group, so it must be strictly less
	// than the modulus P.
	if param.G.Cmp(param.P) >= 0 {
		return errors.New("ssh: DSA generator larger than modulus")
	}

	// G must be positive.
	if param.G.Sign() <= 0 {
		return errors.New("ssh: DSA generator must be positive")
	}

	return nil
}

func parseDSA(in []byte) (out ssh.PublicKey, rest []byte, err error) {
	var w struct {
		P, Q, G, Y *big.Int
		Rest       []byte `ssh:"rest"`
	}
	if err := ssh.Unmarshal(in, &w); err != nil {
		return nil, nil, err
	}

	param := dsa.Parameters{
		P: w.P,
		Q: w.Q,
		G: w.G,
	}
	if err := checkDSAParams(&param); err != nil {
		return nil, nil, err
	}

	// The public value Y must be a non-zero element of the group, i.e.
	// strictly between 0 and P. crypto/dsa.Verify does not range-check Y,
	// so we reject out-of-range values here to prevent a maliciously
	// oversized Y from slowing verification.
	if w.Y.Sign() <= 0 || w.Y.Cmp(w.P) >= 0 {
		return nil, nil, errors.New("ssh: DSA public value Y out of range")
	}

	key := &dsaPublicKey{
		Parameters: param,
		Y:          w.Y,
	}
	return key, w.Rest, nil
}

func (k *dsaPublicKey) Marshal() []byte {
	w := struct {
		Name       string
		P, Q, G, Y *big.Int
	}{
		k.Type(),
		k.P,
		k.Q,
		k.G,
		k.Y,
	}

	return ssh.Marshal(&w)
}

func (k *dsaPublicKey) Verify(data []byte, sig *ssh.Signature) error {
	if sig.Format != k.Type() {
		return fmt.Errorf("ssh: signature type %s for key type %s", sig.Format, k.Type())
	}

	newHash, err := hashFunc(sig.Format)
	if err != nil {
		return err
	}

	h := newHash()
	h.Write(data)
	digest := h.Sum(nil)

	if len(sig.Blob) != 40 {
		return errors.New("ssh: DSA signature parse error")
	}

	r := new(big.Int).SetBytes(sig.Blob[:20])
	s := new(big.Int).SetBytes(sig.Blob[20:])
	if dsa.Verify((*dsa.PublicKey)(k), digest, r, s) {
		return nil
	}

	return errors.New("ssh: signature did not verify")
}

func (k *dsaPublicKey) CryptoPublicKey() crypto.PublicKey {
	return (*dsa.PublicKey)(k)
}

func NewDSAPrivateKey(key *dsa.PrivateKey) ssh.Signer {
	return &dsaPrivateKey{key}
}

type dsaPrivateKey struct {
	*dsa.PrivateKey
}

func (k *dsaPrivateKey) PublicKey() ssh.PublicKey {
	return (*dsaPublicKey)(&k.PrivateKey.PublicKey)
}

func (k *dsaPrivateKey) Sign(rand io.Reader, data []byte) (*ssh.Signature, error) {
	return k.SignWithAlgorithm(rand, data, k.PublicKey().Type())
}

func (k *dsaPrivateKey) Algorithms() []string {
	return []string{k.PublicKey().Type()}
}

func (k *dsaPrivateKey) SignWithAlgorithm(rand io.Reader, data []byte, algorithm string) (*ssh.Signature, error) {
	if algorithm != "" && algorithm != k.PublicKey().Type() {
		return nil, fmt.Errorf("ssh: unsupported signature algorithm %s", algorithm)
	}

	newHash, err := hashFunc(k.PublicKey().Type())
	if err != nil {
		return nil, err
	}

	h := newHash()
	h.Write(data)
	digest := h.Sum(nil)

	r, s, err := dsa.Sign(rand, k.PrivateKey, digest)
	if err != nil {
		return nil, err
	}

	sig := make([]byte, 40)
	rb := r.Bytes()
	sb := s.Bytes()

	copy(sig[20-len(rb):20], rb)
	copy(sig[40-len(sb):], sb)

	return &ssh.Signature{
		Format: k.PublicKey().Type(),
		Blob:   sig,
	}, nil
}

func ParseDSARawPrivateKey(pemBytes []byte) (any, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("ssh: no key found")
	}

	if encryptedBlock(block) {
		return nil, errors.New("ssh: this private key is passphrase protected")
	}

	switch block.Type {
		case "PRIVATE KEY":
			return ParseDSAPrivateKeyFromPem(block.Bytes, nil)
		case "OPENSSH PRIVATE KEY":
			key, _, err := ParseOpenSSHPrivateKey(block.Bytes)

			return key, err
		default:
			return nil, fmt.Errorf("ssh: unsupported key type %q", block.Type)
	}
}

func ParseDSARawPrivateKeyWithPassphrase(pemBytes, passphrase []byte) (any, error) {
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

	key, err := ParseDSAPrivateKeyFromPem(block.Bytes, passphrase)
	if err != nil {
		return nil, fmt.Errorf("ssh: cannot decode encrypted private keys: %v", err)
	}

	return key, nil
}

func ParseDSAPrivateKeyFromPem(privateKeyPem []byte, pwd []byte) (any, error) {
	var block *pem.Block

	block, _ = pem.Decode(privateKeyPem)
	if block == nil {
		return nil, errors.New("failed to decode private key")
	}

	if pwd == nil {
		return x509.ParsePKCS8PrivateKey(block.Bytes)
	}

	blockDecrypted, err := pkcs8.DecryptPEMBlock(block, pwd)
	if err != nil {
		return nil, errors.New("failed to decode private key")
	}

	return x509.ParsePKCS8PrivateKey(blockDecrypted)
}

