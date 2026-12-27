package ssh

import (
    "fmt"
    "hash"
    "crypto"
    "strings"
    "encoding/pem"

    "golang.org/x/crypto/ssh"
)

// PubKey Parser
type PubKeyParser = func(in []byte) (ssh.PublicKey, []byte, error)

var pubKeyParsers = make(map[string]PubKeyParser)

// Add PubKey Parser
func AddPubKeyParser(name string, parser PubKeyParser) {
    pubKeyParsers[name] = parser
}

// Get PubKey Parser
func GetPubKeyParser(name string) PubKeyParser {
    if parser, ok := pubKeyParsers[name]; ok {
        return parser
    }

    return nil
}

var hashFuncs = make(map[string]func() hash.Hash)

// Add HashFunc
func AddHashFunc(name string, fn func() hash.Hash) {
    hashFuncs[name] = fn
}

// Get HashFunc
func GetHashFunc(name string) func() hash.Hash {
    if fn, ok := hashFuncs[name]; ok {
        return fn
    }

    return nil
}

type NewPublicKeyFunc = func(k any) (ssh.PublicKey, error)

var newPublicKeyFuncs = make(map[string]NewPublicKeyFunc)

func AddNewPublicKeyFunc(name string, fn NewPublicKeyFunc) {
    newPublicKeyFuncs[name] = fn
}

func GetNewPublicKeyFunc(name string) NewPublicKeyFunc {
    if fn, ok := newPublicKeyFuncs[name]; ok {
        return fn
    }

    return nil
}

type NewSignerFromKeyFunc = func(k any) (ssh.Signer, error)

var newSignerFromKeyFuncs = make(map[string]NewSignerFromKeyFunc)

func AddNewSignerFromKeyFunc(name string, fn NewSignerFromKeyFunc) {
    newSignerFromKeyFuncs[name] = fn
}

func GetNewSignerFromKeyFunc(name string) NewSignerFromKeyFunc {
    if fn, ok := newSignerFromKeyFuncs[name]; ok {
        return fn
    }

    return nil
}

type ParseRawPrivateKeyFunc = func(pemBytes []byte) (any, error)

var parseRawPrivateKeyFuncs = make([]ParseRawPrivateKeyFunc, 0)

func AddParseRawPrivateKeyFunc(fn ParseRawPrivateKeyFunc) {
    parseRawPrivateKeyFuncs = append(parseRawPrivateKeyFuncs, fn)
}

type ParseRawPrivateKeyWithPassphraseFunc = func(pemBytes, passphrase []byte) (any, error)

var parseRawPrivateKeyWithPassphraseFuncs = make([]ParseRawPrivateKeyWithPassphraseFunc, 0)

func AddNParseRawPrivateKeyWithPassphraseFunc(fn ParseRawPrivateKeyWithPassphraseFunc) {
    parseRawPrivateKeyWithPassphraseFuncs = append(parseRawPrivateKeyWithPassphraseFuncs, fn)
}

func encryptedBlock(block *pem.Block) bool {
    return strings.Contains(block.Headers["Proc-Type"], "ENCRYPTED")
}

func hashFunc(format string) (func() hash.Hash, error) {
    h := GetHashFunc(format)
    if h != nil {
        return h, nil
    }

    return nil, fmt.Errorf("ssh: hash algorithm for format %q not mapped", format)
}

func init() {
    AddHashFunc(ssh.KeyAlgoRSASHA256, crypto.SHA256.New)
    AddHashFunc(ssh.KeyAlgoECDSA256, crypto.SHA256.New)
    AddHashFunc(ssh.KeyAlgoSKED25519, crypto.SHA256.New)
    AddHashFunc(ssh.KeyAlgoSKECDSA256, crypto.SHA256.New)

    AddHashFunc(ssh.KeyAlgoECDSA384, crypto.SHA384.New)
    AddHashFunc(ssh.KeyAlgoRSASHA512, crypto.SHA512.New)
    AddHashFunc(ssh.KeyAlgoECDSA521, crypto.SHA512.New)
    AddHashFunc(ssh.KeyAlgoRSA, crypto.SHA1.New)

    AddHashFunc(KeyAlgoDSA, crypto.SHA1.New)
}


