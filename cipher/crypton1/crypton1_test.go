package crypton1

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
            t.Errorf("fail: encrypted equal plaintext \n")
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
            t.Errorf("fail: encrypted equal plaintext \n")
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
            t.Errorf("fail: encrypted equal plaintext \n")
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
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            "00112233445566778899aabbccddeeff",
            "ddfa648f2c1de671a4d974486c5edb32",
        },
        {
            "000102030405060708090a0b0c0d0e0f1011121314151617",
            "00112233445566778899aabbccddeeff",
            "1a4dd8e16763bdf12258e212cb6fe902",
        },
        {
            "000102030405060708090a0b0c0d0e0f",
            "00112233445566778899aabbccddeeff",
            "973ed7133c4ac64e3ed9f9ee8e2487c2",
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
