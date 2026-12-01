package mldsa

import (
    "crypto/mldsa"
)

// Get PrivateKey
func (this MLDSA) GetPrivateKey() *mldsa.PrivateKey {
    return this.privateKey
}

// Get PrivateKeySeed
func (this MLDSA) GetPrivateKeySeed() []byte {
    return this.privateKey.Bytes()
}

// Get PublicKey
func (this MLDSA) GetPublicKey() *mldsa.PublicKey {
    return this.publicKey
}

// get PublicKey data []byte
func (this MLDSA) GetPublicKeyEncoding() []byte {
    return this.publicKey.Bytes()
}

// Get Parameters
func (this MLDSA) GetParameters() mldsa.Parameters {
    return this.parameters
}

// Get Options
func (this MLDSA) GetOptions() *Options {
    return this.options
}

// Get keyData
func (this MLDSA) GetKeyData() []byte {
    return this.keyData
}

// Get data
func (this MLDSA) GetData() []byte {
    return this.data
}

// Get parsedData
func (this MLDSA) GetParsedData() []byte {
    return this.parsedData
}

// Get verify
func (this MLDSA) GetVerify() bool {
    return this.verify
}

// Get Error list
func (this MLDSA) GetErrors() []error {
    return this.Errors
}
