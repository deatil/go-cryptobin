package mldsa

import (
    "errors"
    "crypto/x509"
    "crypto/mldsa"
    "encoding/pem"

    "github.com/deatil/go-cryptobin/pkcs8"
)

var (
    ErrKeyMustBePEMEncoded = errors.New("go-cryptobin/mldsa: invalid key: Key must be a PEM encoded PKCS8 key")
    ErrNotMLDSAPrivateKey  = errors.New("go-cryptobin/mldsa: key is not a valid MLDSA private key")
    ErrNotMLDSAPublicKey   = errors.New("go-cryptobin/mldsa: key is not a valid MLDSA public key")
)

// Parse PrivateKey From PEM
func (this MLDSA) ParsePrivateKeyFromPEM(key []byte) (*mldsa.PrivateKey, error) {
    var err error

    var block *pem.Block
    if block, _ = pem.Decode(key); block == nil {
        return nil, ErrKeyMustBePEMEncoded
    }

    var parsedKey any
    if parsedKey, err = x509.ParsePKCS8PrivateKey(block.Bytes); err != nil {
        return nil, ErrNotMLDSAPrivateKey
    }

    if pkey, ok := parsedKey.(*mldsa.PrivateKey); ok {
        return pkey, nil
    }

    return nil, ErrNotMLDSAPrivateKey
}

// Parse PrivateKey From PEM With Password
func (this MLDSA) ParsePrivateKeyFromPEMWithPassword(key []byte, password string) (*mldsa.PrivateKey, error) {
    var err error

    var block *pem.Block
    if block, _ = pem.Decode(key); block == nil {
        return nil, ErrKeyMustBePEMEncoded
    }

    var blockDecrypted []byte
    if blockDecrypted, err = pkcs8.DecryptPEMBlock(block, []byte(password)); err != nil {
        return nil, err
    }

    var parsedKey any
    if parsedKey, err = x509.ParsePKCS8PrivateKey(blockDecrypted); err != nil {
        return nil, ErrNotMLDSAPrivateKey
    }

    if pkey, ok := parsedKey.(*mldsa.PrivateKey); ok {
        return pkey, nil
    }

    return nil, ErrNotMLDSAPrivateKey
}

// Parse PublicKey From PEM
func (this MLDSA) ParsePublicKeyFromPEM(key []byte) (*mldsa.PublicKey, error) {
    var err error

    var block *pem.Block
    if block, _ = pem.Decode(key); block == nil {
        return nil, ErrKeyMustBePEMEncoded
    }

    var parsedKey any
    if parsedKey, err = x509.ParsePKIXPublicKey(block.Bytes); err != nil {
        if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
            parsedKey = cert.PublicKey
        } else {
            return nil, err
        }
    }

    if pkey, ok := parsedKey.(*mldsa.PublicKey); ok {
        return pkey, nil
    }

    return nil, ErrNotMLDSAPublicKey
}
