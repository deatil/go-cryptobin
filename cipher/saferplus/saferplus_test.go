package saferplus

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

func Test_Key16_Check(t *testing.T) {
    key := []byte{ 41, 35, 190, 132, 225, 108, 214, 174, 
        82, 144, 73, 241, 241, 187, 233, 235 }
    plaintext := []byte{ 179, 166, 219, 60, 135, 12, 62, 153, 
        36, 94, 13, 28, 6, 183, 71, 222 }
    ciphertext := []byte{ 224, 31, 182, 10, 12, 255, 84, 70, 
        127, 13, 89, 249, 9, 57, 165, 220 }

    cipher, err := NewCipher(key)
    if err != nil {
        t.Fatal(err.Error())
    }

    var encrypted [16]byte
    cipher.Encrypt(encrypted[:], plaintext)

    if !bytes.Equal(ciphertext, encrypted[:]) {
        t.Errorf("Encrypt error: got=%x, want=%s\n", encrypted, ciphertext)
    }

    var decrypted [16]byte
    cipher.Decrypt(decrypted[:], ciphertext)

    if !bytes.Equal(plaintext, decrypted[:]) {
        t.Errorf("Decrypt error: got=%x, want=%s\n", decrypted, plaintext)
    }
}

func Test_Key24_Check(t *testing.T) {
    key := []byte{ 72, 211, 143, 117, 230, 217, 29, 42, 
        229, 192, 247, 43, 120, 129, 135, 68, 
        14, 95, 80, 0, 212, 97, 141, 190 }
    plaintext := []byte{ 123, 5, 21, 7, 59, 51, 130, 31, 
        24, 112, 146, 218, 100, 84, 206, 177 }
    ciphertext := []byte{ 92, 136, 4, 63, 57, 95, 100, 0, 
        150, 130, 130, 16, 193, 111, 219, 133 }

    cipher, err := NewCipher(key)
    if err != nil {
        t.Fatal(err.Error())
    }

    var encrypted [16]byte
    cipher.Encrypt(encrypted[:], plaintext)

    if !bytes.Equal(ciphertext, encrypted[:]) {
        t.Errorf("Encrypt error: got=%x, want=%s\n", encrypted, ciphertext)
    }

    var decrypted [16]byte
    cipher.Decrypt(decrypted[:], ciphertext)

    if !bytes.Equal(plaintext, decrypted[:]) {
        t.Errorf("Decrypt error: got=%x, want=%s\n", decrypted, plaintext)
    }
}

func Test_Key32_Check(t *testing.T) {
    key := []byte{ 243, 168, 141, 254, 190, 242, 235, 113, 
        255, 160, 208, 59, 117, 6, 140, 126,
        135, 120, 115, 77, 208, 190, 130, 190, 
        219, 194, 70, 65, 43, 140, 250, 48 }
    plaintext := []byte{ 127, 112, 240, 167, 84, 134, 50, 149, 
        170, 91, 104, 19, 11, 230, 252, 245 }
    ciphertext := []byte{ 88, 11, 25, 36, 172, 229, 202, 213, 
        170, 65, 105, 153, 220, 104, 153, 138 }

    cipher, err := NewCipher(key)
    if err != nil {
        t.Fatal(err.Error())
    }

    var encrypted [16]byte
    cipher.Encrypt(encrypted[:], plaintext)

    if !bytes.Equal(ciphertext, encrypted[:]) {
        t.Errorf("Encrypt error: got=%x, want=%s\n", encrypted, ciphertext)
    }

    var decrypted [16]byte
    cipher.Decrypt(decrypted[:], ciphertext)

    if !bytes.Equal(plaintext, decrypted[:]) {
        t.Errorf("Decrypt error: got=%x, want=%s\n", decrypted, plaintext)
    }
}

func Test_Key_Check(t *testing.T) {
    keyHex := "80000000000000000000000000000000"
    plaintextHex := "00000000000000000000000000000000"
    ciphertextHex := "a12f335014b4d665db87b5d83badaf25"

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
        t.Errorf("Encrypt error: got=%x, want=%s\n", encrypted, ciphertext)
    }

    var decrypted [16]byte
    cipher.Decrypt(decrypted[:], ciphertext)

    if !bytes.Equal(plaintext, decrypted[:]) {
        t.Errorf("Decrypt error: got=%x, want=%s\n", decrypted, plaintext)
    }
}
