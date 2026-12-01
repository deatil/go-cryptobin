package mldsa

import (
    "crypto/mldsa"
)

type (
    Options = mldsa.Options
)

type MLDSA struct {
    // PrivateKey
    privateKey *mldsa.PrivateKey

    // PublicKey
    publicKey *mldsa.PublicKey

    // Parameters
    parameters mldsa.Parameters

    // options
    options *Options

    // [PrivateKey/PublicKey]data
    keyData []byte

    // input data
    data []byte

    // parsed data
    parsedData []byte

    // verify data
    verify bool

    // error list
    Errors []error
}

// NewMLDSA
func NewMLDSA() MLDSA {
    return MLDSA{
        parameters: mldsa.MLDSA65(),
        options: &Options{
            Context: "",
        },
        verify:  false,
        Errors:  make([]error, 0),
    }
}

// New MLDSA
func New() MLDSA {
    return NewMLDSA()
}

var (
    // default New MLDSA
    defaultMLDSA = NewMLDSA()
)
