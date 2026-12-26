package pkcs12

import (
    "io"
    "sync"
    "errors"
    "crypto"
    "encoding/asn1"
)

// cipher interface
type Cipher interface {
    // oid
    OID() asn1.ObjectIdentifier

    // key size
    KeySize() int

    // has KeyLength
    HasKeyLength() bool

    // if password need Bmp format
    NeedBmpPassword() bool

    // Encrypt, return: [ciphertext, params, error]
    Encrypt(rand io.Reader, key, plaintext []byte) ([]byte, []byte, error)

    // Decrypt
    Decrypt(key, params, ciphertext []byte) ([]byte, error)
}

// Key interface
type Key interface {
    // encode private key
    MarshalPrivateKey(privateKey crypto.PrivateKey) (pkData []byte, err error)

    // encode PKCS8 private key
    MarshalPKCS8PrivateKey(privateKey crypto.PrivateKey) (pkData []byte, err error)

    // parse PKCS8 private key
    ParsePKCS8PrivateKey(pkData []byte) (crypto.PrivateKey, error)
}

// MacKDFParameters
type MacKDFParameters interface {
    // Verify message
    Verify(message []byte, password []byte) (err error)
}

// KDF options interface
type MacKDFOpts interface {
    // Compute
    Compute(message []byte, password []byte) (data MacKDFParameters, err error)
}

// =================

// defaultKeys
var defaultKeys = NewKeys()

// key function
type KeyFunc = func() Key

// Key data
type Keys struct {
    // rw mutex
    mu sync.RWMutex

    keys map[string]KeyFunc
}

func NewKeys() *Keys {
    return &Keys {
        keys: make(map[string]KeyFunc),
    }
}

// add Key
func (this *Keys) AddKey(name string, key KeyFunc) {
    this.mu.Lock()
    defer this.mu.Unlock()

    this.keys[name] = key
}

// add Key
func AddKey(name string, key KeyFunc) {
    defaultKeys.AddKey(name, key)
}

// get Key
func (this *Keys) GetKey(name string) (KeyFunc, error) {
    this.mu.RLock()
    defer this.mu.RUnlock()

    key, ok := this.keys[name]
    if !ok {
        return nil, errors.New("go-cryptobin/pkcs12: unsupported key type " + name)
    }

    return key, nil
}

// get Key
func GetKey(name string) (KeyFunc, error) {
    return defaultKeys.GetKey(name)
}

// all keys
func (this *Keys) All() map[string]KeyFunc {
    this.mu.RLock()
    defer this.mu.RUnlock()

    return this.keys
}

// all keys
func AllKey() map[string]KeyFunc {
    return defaultKeys.All()
}

// copy
func (this *Keys) Clone() *Keys {
    this.mu.RLock()
    defer this.mu.RUnlock()

    return &Keys {
        keys: this.keys,
    }
}

// copy
func CloneKeys() *Keys {
    return defaultKeys.Clone()
}
