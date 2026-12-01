package mldsa

import (
    "crypto/mldsa"

    "github.com/deatil/go-cryptobin/tool/pem"
    "github.com/deatil/go-cryptobin/tool/encoding"
)

// GenerateKey
func (this MLDSA) GenerateKey() MLDSA {
    privateKey, err := mldsa.GenerateKey(this.parameters)
    if err != nil {
        return this.AppendError(err)
    }

    this.privateKey = privateKey
    this.publicKey  = privateKey.PublicKey()

    return this
}

func GenerateKey() MLDSA {
    return defaultMLDSA.GenerateKey()
}

// ==========

// From PrivateKey bytes
func (this MLDSA) FromPrivateKey(key []byte) MLDSA {
    parsedKey, err := this.ParsePrivateKeyFromPEM(key)
    if err != nil {
        return this.AppendError(err)
    }

    this.privateKey = parsedKey
    return this
}

// From PrivateKey bytes
func FromPrivateKey(key []byte) MLDSA {
    return defaultMLDSA.FromPrivateKey(key)
}

// From PrivateKey bytes With Password
func (this MLDSA) FromPrivateKeyWithPassword(key []byte, password string) MLDSA {
    parsedKey, err := this.ParsePrivateKeyFromPEMWithPassword(key, password)
    if err != nil {
        return this.AppendError(err)
    }

    this.privateKey = parsedKey
    return this
}

// From PrivateKey bytes With Password
func FromPrivateKeyWithPassword(key []byte, password string) MLDSA {
    return defaultMLDSA.FromPrivateKeyWithPassword(key, password)
}

// From PublicKey bytes
func (this MLDSA) FromPublicKey(key []byte) MLDSA {
    parsedKey, err := this.ParsePublicKeyFromPEM(key)
    if err != nil {
        return this.AppendError(err)
    }

    this.publicKey = parsedKey
    return this
}

// From PublicKey bytes
func FromPublicKey(key []byte) MLDSA {
    return defaultMLDSA.FromPublicKey(key)
}

// ==========

// From PrivateKey Der bytes
func (this MLDSA) FromPrivateKeyDer(der []byte) MLDSA {
    key := pem.EncodeToPEM(der, "PRIVATE KEY")

    parsedKey, err := this.ParsePrivateKeyFromPEM(key)
    if err != nil {
        return this.AppendError(err)
    }

    this.privateKey = parsedKey
    return this
}

// From PrivateKey Der bytes
func FromPrivateKeyDer(der []byte) MLDSA {
    return defaultMLDSA.FromPrivateKeyDer(der)
}

// From PublicKey Der bytes
func (this MLDSA) FromPublicKeyDer(der []byte) MLDSA {
    key := pem.EncodeToPEM(der, "PUBLIC KEY")

    parsedKey, err := this.ParsePublicKeyFromPEM(key)
    if err != nil {
        return this.AppendError(err)
    }

    this.publicKey = parsedKey
    return this
}

// From PublicKey Der bytes
func FromPublicKeyDer(der []byte) MLDSA {
    return defaultMLDSA.FromPublicKeyDer(der)
}

// ==========

// From PrivateKey Seed bytes
func (this MLDSA) FromPrivateKeySeed(seed []byte) MLDSA {
    privateKey, err := mldsa.NewPrivateKey(this.parameters, seed)
    if err != nil {
        return this.AppendError(err)
    }

    this.privateKey = privateKey
    return this
}

// From PrivateKey Seed bytes
func FromPrivateKeySeed(seed []byte) MLDSA {
    return defaultMLDSA.FromPrivateKeySeed(seed)
}

// From PublicKey encoding bytes
func (this MLDSA) FromPublicKeyEncoding(encoding []byte) MLDSA {
    publicKey, err := mldsa.NewPublicKey(this.parameters, encoding)
    if err != nil {
        return this.AppendError(err)
    }

    this.publicKey = publicKey
    return this
}

// From PublicKey encoding bytes
func FromPublicKeyEncoding(seed []byte) MLDSA {
    return defaultMLDSA.FromPublicKeyEncoding(seed)
}

// ==========

// From Bytes
func (this MLDSA) FromBytes(data []byte) MLDSA {
    this.data = data
    return this
}

// From Bytes
func FromBytes(data []byte) MLDSA {
    return defaultMLDSA.FromBytes(data)
}

// From String
func (this MLDSA) FromString(data string) MLDSA {
    this.data = []byte(data)
    return this
}

// From String
func FromString(data string) MLDSA {
    return defaultMLDSA.FromString(data)
}

// From Base64 String
func (this MLDSA) FromBase64String(data string) MLDSA {
    newData, err := encoding.Base64Decode(data)

    this.data = newData
    return this.AppendError(err)
}

// From Base64 String
func FromBase64String(data string) MLDSA {
    return defaultMLDSA.FromBase64String(data)
}

// From Hex String
func (this MLDSA) FromHexString(data string) MLDSA {
    newData, err := encoding.HexDecode(data)

    this.data = newData
    return this.AppendError(err)
}

// From Hex String
func FromHexString(data string) MLDSA {
    return defaultMLDSA.FromHexString(data)
}
