package pkcs12

import (
    "errors"
    "crypto"
    "crypto/x509"
)

// mldsa
type KeyMLDSA struct {}

func (this KeyMLDSA) MarshalPrivateKey(privateKey crypto.PrivateKey) ([]byte, error) {
    pkData, err := x509.MarshalPKCS8PrivateKey(privateKey)
    if err != nil {
        return nil, errors.New("go-cryptobin/pkcs12: private key is err")
    }

    return pkData, nil
}

func (this KeyMLDSA) MarshalPKCS8PrivateKey(privateKey crypto.PrivateKey) ([]byte, error) {
    pkData, err := x509.MarshalPKCS8PrivateKey(privateKey)
    if err != nil {
        return nil, errors.New("go-cryptobin/pkcs12: error encoding PKCS#8 private key: " + err.Error())
    }

    return pkData, nil
}

func (this KeyMLDSA) ParsePKCS8PrivateKey(pkData []byte) (crypto.PrivateKey, error) {
    privateKey, err := x509.ParsePKCS8PrivateKey(pkData)
    if err != nil {
        return nil, errors.New("go-cryptobin/pkcs12: error parsing PKCS#8 private key: " + err.Error())
    }

    return privateKey, nil
}
