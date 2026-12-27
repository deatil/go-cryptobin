package ssh

import (
    "fmt"
    "errors"
    "crypto"
    "crypto/mldsa"

    "golang.org/x/crypto/ssh"
)

const (
    // KeyAlgoMLDSA44, KeyAlgoMLDSA65 and KeyAlgoMLDSA87 are the ML-DSA
    // algorithms of [SSH-MLDSA].
    KeyAlgoMLDSA44 = "ssh-mldsa-44"
    KeyAlgoMLDSA65 = "ssh-mldsa-65"
    KeyAlgoMLDSA87 = "ssh-mldsa-87"

    // KeyAlgoMLDSA44Ed25519 is the ML-DSA-44 and Ed25519 composite algorithm
    // of [SSH-COMPOSITE-SIGS].
    KeyAlgoMLDSA44Ed25519 = "ssh-mldsa44-ed25519"
)

// mldsa key
type KeyMLDSA struct {}

// Marshal key
func (this KeyMLDSA) Marshal(key crypto.PrivateKey, comment string) (string, []byte, []byte, error) {
    k, ok := key.(*mldsa.PrivateKey)
    if !ok {
        return "", nil, nil, errors.New(fmt.Sprintf("unsupported key type %T", key))
    }

    keyType := mldsaKeyAlgo(k.PublicKey().Parameters())

    pub := k.PublicKey().Bytes()

    // Marshal public key.
    pubKey := struct {
        KeyType  string
        Pub      []byte
    }{
        keyType, pub,
    }
    pubkey := ssh.Marshal(pubKey)

    // Marshal private key.
    prikey := struct {
        Pub     []byte
        Priv    []byte
        Comment string
    }{
        pub, k.Bytes(), comment,
    }
    rest := ssh.Marshal(prikey)

    return keyType, pubkey, rest, nil
}

// Parse key
func (this KeyMLDSA) Parse(rest []byte, keytype string) (crypto.PrivateKey, string, error) {
    key := struct {
        Pub     []byte
        Priv    []byte
        Comment string
        Pad     []byte `ssh:"rest"`
    }{}

    if err := ssh.Unmarshal(rest, &key); err != nil {
        return nil, "", errors.New("error unmarshaling key." + err.Error())
    }

    if err := checkOpenSSHKeyPadding(key.Pad); err != nil {
        return nil, "", err
    }

    params, err := mldsaParameters(keytype)
    if err != nil {
        return nil, "", err
    }

    mk, err := mldsa.NewPrivateKey(params, key.Priv)
    if err != nil {
        return nil, "", err
    }

    return mk, key.Comment, nil
}

// mldsaParameters returns the ML-DSA parameter set for the given public key
// algorithm name.
func mldsaParameters(algo string) (mldsa.Parameters, error) {
    switch algo {
    case KeyAlgoMLDSA44:
        return mldsa.MLDSA44(), nil
    case KeyAlgoMLDSA65:
        return mldsa.MLDSA65(), nil
    case KeyAlgoMLDSA87:
        return mldsa.MLDSA87(), nil
    default:
        return mldsa.Parameters{}, fmt.Errorf("ssh: not an ML-DSA algorithm: %q", algo)
    }
}

func mldsaParametersFromPublicKeySize(size int) (mldsa.Parameters, error) {
    switch size {
    case mldsa.MLDSA44PublicKeySize:
        return mldsa.MLDSA44(), nil
    case mldsa.MLDSA65PublicKeySize:
        return mldsa.MLDSA65(), nil
    case mldsa.MLDSA87PublicKeySize:
        return mldsa.MLDSA87(), nil
    default:
        return mldsa.Parameters{}, fmt.Errorf("ssh: not an ML-DSA size: %d", size)
    }
}

// mldsaKeyAlgo returns the public key algorithm name for the given ML-DSA
// parameter set.
func mldsaKeyAlgo(params mldsa.Parameters) string {
    switch params {
    case mldsa.MLDSA44():
        return KeyAlgoMLDSA44
    case mldsa.MLDSA65():
        return KeyAlgoMLDSA65
    case mldsa.MLDSA87():
        return KeyAlgoMLDSA87
    default:
        panic("ssh: unknown ML-DSA parameter set: " + params.String())
    }
}
