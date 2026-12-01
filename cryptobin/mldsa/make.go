package mldsa

import (
    "errors"
    "encoding/pem"
    "crypto/mldsa"
)

// Make PublicKey
func (this MLDSA) MakePublicKey() MLDSA {
    this.publicKey = &mldsa.PublicKey{}

    if this.privateKey == nil {
        err := errors.New("go-cryptobin/mldsa: privateKey empty.")
        return this.AppendError(err)
    }

    this.publicKey = this.privateKey.Public().(*mldsa.PublicKey)

    return this
}

// Make Key Der data
func (this MLDSA) MakeKeyDer() MLDSA {
    var block *pem.Block
    if block, _ = pem.Decode(this.keyData); block == nil {
        err := errors.New("go-cryptobin/mldsa: keyData error.")
        return this.AppendError(err)
    }

    this.keyData = block.Bytes

    return this
}
