package ecdh

import (
    "io"
    "errors"

    "golang.org/x/crypto/sha3"

    "github.com/deatil/go-cryptobin/pubkey/ed521"
    ed521_curve "github.com/deatil/go-cryptobin/elliptic/edwards521"
)

func X521() Curve {
    return defaultX521
}

var defaultX521 = &x521Curve{}

type x521Curve struct{}

func (c *x521Curve) String() string {
    return "X521"
}

func (c *x521Curve) GenerateKey(rand io.Reader) (*PrivateKey, error) {
    key, err := ed521.GenerateKey(rand)
    if err != nil {
        return nil, err
    }

    return c.NewPrivateKey(key.Seed())
}

func (c *x521Curve) NewPrivateKey(key []byte) (*PrivateKey, error) {
    if len(key) != ed521.SeedSize {
        return nil, errors.New("go-cryptobin/ecdh: invalid X521 private key size")
    }

    return &PrivateKey{
        NamedCurve: c,
        KeyBytes:   append([]byte{}, key...),
    }, nil
}

func (c *x521Curve) PrivateKeyToPublicKey(key *PrivateKey) *PublicKey {
    if key.NamedCurve != c {
        panic("go-cryptobin/ecdh: X521 converting the wrong key type")
    }

    x, err := ed521.NewKeyFromSeed(key.Bytes())
    if err != nil {
        panic("go-cryptobin/ecdh: invalid X521 PrivateKey")
    }
    pub := x.Public().(*ed521.PublicKey)

    publicKey := ed521_curve.MarshalPoint(ed521_curve.ED521(), pub.X, pub.Y)

    k := &PublicKey{
        NamedCurve: key.NamedCurve,
        KeyBytes:   publicKey,
    }

    return k
}

func (c *x521Curve) NewPublicKey(key []byte) (*PublicKey, error) {
    if len(key) != ed521.PublicKeySize {
        return nil, errors.New("go-cryptobin/ecdh: invalid X521 public key")
    }

    return &PublicKey{
        NamedCurve: c,
        KeyBytes:   append([]byte{}, key...),
    }, nil
}

func (c *x521Curve) ECDH(local *PrivateKey, remote *PublicKey) ([]byte, error) {
    curve := ed521_curve.ED521()

    xx, yy := ed521_curve.UnmarshalPoint(curve, remote.Bytes())
    if xx == nil {
        return nil, errors.New("go-cryptobin/ecdh: failed to unmarshal X521 curve point")
    }

	h := make([]byte, 132)
	sha3.ShakeSum256(h, local.Bytes())
	scalar := ed521_curve.GetPrivateScalar(h[:66])

    x, _ := curve.ScalarMult(xx, yy, scalar)
	if x.Sign() == 0 {
		return nil, errors.New("go-cryptobin/ecdh: invalid X521 shared secret")
	}

    preMasterSecret := make([]byte, (curve.Params().BitSize+7)>>3)
    xBytes := x.Bytes()
    copy(preMasterSecret[len(preMasterSecret)-len(xBytes):], xBytes)

    return preMasterSecret, nil
}

func X521PublicKeyToECDH(pub *ed521.PublicKey) (*PublicKey, error) {
    publicKey := ed521_curve.MarshalPoint(ed521_curve.ED521(), pub.X, pub.Y)
    if len(publicKey) != ed521.PublicKeySize {
        return nil, errors.New("go-cryptobin/ecdh: ed521 PublicKey error")
    }

    return X521().NewPublicKey(publicKey)
}

func X521PrivateKeyToECDH(priv *ed521.PrivateKey) (*PrivateKey, error) {
    key := priv.D.FillBytes(make([]byte, ed521.SeedSize))
    return X521().NewPrivateKey(key)
}
