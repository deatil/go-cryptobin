package mldsa

import (
    "crypto/mldsa"
)

// With PrivateKey
func (this MLDSA) WithPrivateKey(data *mldsa.PrivateKey) MLDSA {
    this.privateKey = data

    return this
}

// With PublicKey
func (this MLDSA) WithPublicKey(data *mldsa.PublicKey) MLDSA {
    this.publicKey = data

    return this
}

// With parameters
func (this MLDSA) WithParameters(parameters mldsa.Parameters) MLDSA {
    this.parameters = parameters

    return this
}

// With options
func (this MLDSA) WithOptions(opt *Options) MLDSA {
    this.options = opt

    return this
}

func (this MLDSA) SetOptions(context string) MLDSA {
    this.options = &Options{
        Context: context,
    }

    return this
}

// With data
func (this MLDSA) WithData(data []byte) MLDSA {
    this.data = data

    return this
}

// With parsedData
func (this MLDSA) WithParsedData(data []byte) MLDSA {
    this.parsedData = data

    return this
}

// With verify
func (this MLDSA) WithVerify(data bool) MLDSA {
    this.verify = data

    return this
}

// With error list
func (this MLDSA) WithErrors(errs []error) MLDSA {
    this.Errors = errs

    return this
}
