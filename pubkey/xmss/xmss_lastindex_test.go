package xmss_test

import (
    "crypto/rand"
    "encoding/hex"
    "testing"

    base "github.com/deatil/go-cryptobin/pubkey/xmss"
    "github.com/deatil/go-cryptobin/pubkey/xmss/xmss"
    "github.com/deatil/go-cryptobin/pubkey/xmss/xmssmt"
)

// XMSS / XMSS^MT signature at the last index idx = 2^h - 1, through the exported API.
// Run: go test -v -run 'TestXMSSLastIndex' ./pubkey/xmss/xmss/ -timeout=60m
// Run: go test -v -run 'TestXMSSLastIndex' . -timeout=60m
// Run: go test -v -run 'TestXMSSLastIndexSequential' . -timeout=60m
// TestXMSSLastIndexSequential signs 2^10 times from a fresh key instead of setting the index

type set struct {
    name     string
    mt       bool
    oid      uint32
    h        uint
    idxBytes int
}

var sets = []set{
    {"XMSS-SHA2_10_256", false, 0x01, 10, 4},
    {"XMSS-SHA2_10_192", false, 0x0d, 10, 4},
    {"XMSS-SHAKE256_10_256", false, 0x10, 10, 4},
    {"XMSS-SHAKE256_10_192", false, 0x13, 10, 4},
    {"XMSSMT-SHA2_20/2_256", true, 0x01, 20, 3},
}

func gen(t *testing.T, s set) (*base.PrivateKey, *base.PublicKey) {
    var priv *base.PrivateKey
    var pub *base.PublicKey
    var err error
    if s.mt {
        priv, pub, err = xmssmt.GenerateKey(rand.Reader, s.oid)
    } else {
        priv, pub, err = xmss.GenerateKey(rand.Reader, s.oid)
    }
    if err != nil {
        t.Fatalf("%s: GenerateKey: %v", s.name, err)
    }
    return priv, pub
}

func sign(s set, priv *base.PrivateKey, msg []byte) ([]byte, error) {
    if s.mt {
        return xmssmt.Sign(priv, msg)
    }
    return xmss.Sign(priv, msg)
}

func verify(s set, pub *base.PublicKey, sm []byte) bool {
    m := make([]byte, len(sm))
    if s.mt {
        return xmssmt.Verify(pub, m, sm)
    }
    return xmss.Verify(pub, m, sm)
}

// setIndex writes idx into the private key returned by GenerateKey: D = OID (4 bytes) || idx || ...
func setIndex(d []byte, idx uint64, idxBytes int) {
    for i := 0; i < idxBytes; i++ {
        d[4+idxBytes-1-i] = byte(idx >> (8 * i))
    }
}

// RFC 8391 Section 4.1.11 / 4.2.4: idx_sig runs from 0 to 2^h - 1, and Algorithms 12 and 16 sign
// at any such index, so the signature at 2^h - 1 must verify under the same public key.
func TestXMSSLastIndex(t *testing.T) {
    msg := []byte("abc")
    for _, s := range sets {
        priv, pub := gen(t, s)
        for _, idx := range []uint64{1<<s.h - 2, 1<<s.h - 1} {
            setIndex(priv.D, idx, s.idxBytes)

            sm, err := sign(s, priv, msg)
            if err != nil {
                t.Errorf("%s idx %d: Sign error: %v", s.name, idx, err)
                continue
            }

            ok := verify(s, pub, sm)
            t.Logf("%s idx %d: Sign ok, signature index field %s, Verify = %v (expected true)", s.name, idx, hex.EncodeToString(sm[:s.idxBytes]), ok)
            if !ok {
                t.Errorf("%s idx %d: own signature rejected", s.name, idx)
            }
        }
    }
}

func TestXMSSLastIndexSequential(t *testing.T) {
    s := sets[0]
    priv, pub := gen(t, s)
    msg := []byte("abc")
    for i := uint64(1<<s.h-5); i < 1<<s.h; i++ {
        sm, err := sign(s, priv, msg)
        if err != nil {
            t.Fatalf("signature %d: Sign error: %v", i+1, err)
        }

        if ok := verify(s, pub, sm); !ok || i >= 1<<s.h-5 {
            t.Logf("%s signature %d of %d: index field `%s`, Verify = %v (expected true)", s.name, i+1, 1<<s.h, hex.EncodeToString(sm[:s.idxBytes]), ok)
            if !ok {
                t.Errorf("signature %d rejected", i+1)
            }
        }
    }
}
