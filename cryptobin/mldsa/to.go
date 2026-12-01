package mldsa

import (
    "github.com/deatil/go-cryptobin/tool/encoding"
)

// output key bytes data
func (this MLDSA) ToKeyBytes() []byte {
    return this.keyData
}

// output key string data
func (this MLDSA) ToKeyString() string {
    return string(this.keyData)
}

// ==========

// output bytes data
func (this MLDSA) ToBytes() []byte {
    return this.parsedData
}

// output string data
func (this MLDSA) ToString() string {
    return string(this.parsedData)
}

// output base64 data
func (this MLDSA) ToBase64String() string {
    return encoding.Base64Encode(this.parsedData)
}

// output hex data
func (this MLDSA) ToHexString() string {
    return encoding.HexEncode(this.parsedData)
}

// ==========

// output verify data
func (this MLDSA) ToVerify() bool {
    return this.verify
}

// output verify int data
func (this MLDSA) ToVerifyInt() int {
    if this.verify {
        return 1
    }

    return 0
}
