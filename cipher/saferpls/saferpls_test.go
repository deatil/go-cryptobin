package saferpls

import (
    "bytes"
    "testing"
    "math/rand"
    "encoding/hex"
)

func Test_Key16(t *testing.T) {
    random := rand.New(rand.NewSource(99))
    max := 25

    var encrypted [16]byte
    var decrypted [16]byte

    for i := 0; i < max; i++ {
        key := make([]byte, 16)
        random.Read(key)
        value := make([]byte, 16)
        random.Read(value)

        cipher, err := NewCipher(key)
        if err != nil {
            t.Fatal(err.Error())
        }

        cipher.Encrypt(encrypted[:], value)
        cipher.Decrypt(decrypted[:], encrypted[:])

        if !bytes.Equal(decrypted[:], value[:]) {
            t.Errorf("encryption/decryption failed: encrypted: % 02x, decrypted: % 02x != % 02x\n", encrypted, decrypted, value)
        }
    }
}

func Test_Key24(t *testing.T) {
    random := rand.New(rand.NewSource(99))
    max := 25

    var encrypted [16]byte
    var decrypted [16]byte

    for i := 0; i < max; i++ {
        key := make([]byte, 24)
        random.Read(key)
        value := make([]byte, 16)
        random.Read(value)

        cipher, err := NewCipher(key)
        if err != nil {
            t.Fatal(err.Error())
        }

        cipher.Encrypt(encrypted[:], value)
        cipher.Decrypt(decrypted[:], encrypted[:])

        if !bytes.Equal(decrypted[:], value[:]) {
            t.Errorf("encryption/decryption failed: % 02x != % 02x\n", decrypted, value)
        }
    }
}

func Test_Key32(t *testing.T) {
    random := rand.New(rand.NewSource(99))
    max := 25

    var encrypted [16]byte
    var decrypted [16]byte

    for i := 0; i < max; i++ {
        key := make([]byte, 32)
        random.Read(key)
        value := make([]byte, 16)
        random.Read(value)

        cipher, err := NewCipher(key)
        if err != nil {
            t.Fatal(err.Error())
        }

        cipher.Encrypt(encrypted[:], value)
        cipher.Decrypt(decrypted[:], encrypted[:])

        if !bytes.Equal(decrypted[:], value[:]) {
            t.Errorf("encryption/decryption failed: % 02x != % 02x\n", decrypted, value)
        }
    }
}

func Test_Key_Check(t *testing.T) {
    keyHex := "80000000000000000000000000000000"
    plaintextHex := "00000000000000000000000000000000"
    ciphertextHex := "aa9d022ed60e43a3f359265217775b5b"

    key, _ := hex.DecodeString(keyHex)
    plaintext, _ := hex.DecodeString(plaintextHex)
    ciphertext, _ := hex.DecodeString(ciphertextHex)

    cipher, err := NewCipher(key)
    if err != nil {
        t.Fatal(err.Error())
    }

    var encrypted [16]byte
    cipher.Encrypt(encrypted[:], plaintext)

    if !bytes.Equal(ciphertext, encrypted[:]) {
        t.Errorf("Encrypt error: got=%x, want=%x\n", encrypted, ciphertext)
    }

    var decrypted [16]byte
    cipher.Decrypt(decrypted[:], ciphertext)

    if !bytes.Equal(plaintext, decrypted[:]) {
        t.Errorf("Decrypt error: got=%x, want=%x\n", decrypted, plaintext)
    }
}
