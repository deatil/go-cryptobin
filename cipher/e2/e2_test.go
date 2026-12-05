package e2

import (
    "bytes"
    "encoding/hex"
    "math/rand"
    "testing"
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
            "00000000000000000000000000000000",
            "00000000000000000000000000000000",
            "c2883490b9d9d5e5a03f216edb815fff",
        },
        {
            "80000000000000000000000000000000",
            "00000000000000000000000000000000",
            "7548d23e069c701fb3702c59556b4b5a",
        },
        {
            "115c73ae58a77c4c219b47de1a44acac",
            "255463aef0766f319a06668064926adb",
            "d3d168e0cec3fcb9b1b9ac8781904c8b",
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