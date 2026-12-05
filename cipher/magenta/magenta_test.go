package magenta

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

        cipher1, err := NewCipher(key)
        if err != nil {
            t.Fatal(err.Error())
        }

        cipher1.Encrypt(encrypted[:], value)

        if bytes.Equal(encrypted[:], value[:]) {
            t.Errorf("fail: encrypted equal value\n")
        }

        cipher2, err := NewCipher(key)
        if err != nil {
            t.Fatal(err.Error())
        }

        cipher2.Decrypt(decrypted[:], encrypted[:])

        if !bytes.Equal(decrypted[:], value[:]) {
            t.Errorf("encryption/decryption failed: % 02x != % 02x\n", decrypted, value)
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

        cipher1, err := NewCipher(key)
        if err != nil {
            t.Fatal(err.Error())
        }

        cipher1.Encrypt(encrypted[:], value)

        if bytes.Equal(encrypted[:], value[:]) {
            t.Errorf("fail: encrypted equal value\n")
        }

        cipher2, err := NewCipher(key)
        if err != nil {
            t.Fatal(err.Error())
        }

        cipher2.Decrypt(decrypted[:], encrypted[:])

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

        cipher1, err := NewCipher(key)
        if err != nil {
            t.Fatal(err.Error())
        }

        cipher1.Encrypt(encrypted[:], value)

        if bytes.Equal(encrypted[:], value[:]) {
            t.Errorf("fail: encrypted equal value\n")
        }

        cipher2, err := NewCipher(key)
        if err != nil {
            t.Fatal(err.Error())
        }

        cipher2.Decrypt(decrypted[:], encrypted[:])

        if !bytes.Equal(decrypted[:], value[:]) {
            t.Errorf("encryption/decryption failed: % 02x != % 02x\n", decrypted, value)
        }
    }
}

func TestVectors(t *testing.T) {
    vectors := []struct {
        key, plaintext, ciphertext string
    }{
        {
            "80000000000000000000000000000000",
            "00000000000000000000000000000000",
            "d923ff2b95212ca5581693f71137aafa",
        },
        {
            "00000000000000000000000000000000",
            "00000000000000000000000000000000",
            "ca7d2b729ff35fbd75e8c72e8049f7d4",
        },
    }

    for _, vector := range vectors {
        key, _ := hex.DecodeString(vector.key)
        plaintext, _ := hex.DecodeString(vector.plaintext)
        want, _ := hex.DecodeString(vector.ciphertext)

        block, err := NewCipher(key)
        if err != nil {
            t.Fatal(err)
        }

        got := make([]byte, BlockSize)
        block.Encrypt(got, plaintext)

        if !bytes.Equal(got, want) {
            t.Errorf(
                "Encrypt(%s, %s) = %x, want %x",
                vector.key,
                vector.plaintext,
                got,
                want,
            )
        }

        decrypted := make([]byte, BlockSize)
        block.Decrypt(decrypted, want)

        if !bytes.Equal(decrypted, plaintext) {
            t.Errorf(
                "Decrypt(%x) = %x, want %x",
                want,
                decrypted,
                plaintext,
            )
        }
    }
}
