package mldsa

import (
    "errors"
    "crypto/rand"
    "crypto/mldsa"
)

// privateKey Sign
func (this MLDSA) Sign() MLDSA {
    if this.privateKey == nil {
        err := errors.New("go-cryptobin/mldsa: privateKey empty.")
        return this.AppendError(err)
    }

    sig, err := this.privateKey.Sign(rand.Reader, this.data, this.options)
    if err != nil {
        return this.AppendError(err)
    }

    this.parsedData = []byte(sig)

    return this
}

func (this MLDSA) SignDeterministic() MLDSA {
    if this.privateKey == nil {
        err := errors.New("go-cryptobin/mldsa: privateKey empty.")
        return this.AppendError(err)
    }

    sig, err := this.privateKey.SignDeterministic(this.data, this.options)
    if err != nil {
        return this.AppendError(err)
    }

    this.parsedData = []byte(sig)

    return this
}

// publicKey Verify
func (this MLDSA) Verify(data []byte) MLDSA {
    if this.publicKey == nil {
        err := errors.New("go-cryptobin/mldsa: publicKey empty.")
        return this.AppendError(err)
    }

    err := mldsa.Verify(this.publicKey, data, this.data, this.options)
    if err != nil {
        return this.AppendError(err)
    }

    this.verify = true

    return this
}
