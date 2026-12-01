package mldsa

import (
    "fmt"
    "testing"

    cryptobin_test "github.com/deatil/go-cryptobin/tool/test"
)

var (
    testPrikey = `
-----BEGIN PRIVATE KEY-----
MDQCAQAwCwYJYIZIAWUDBAMSBCKAIBbRB15gndF8gEtIQokaAYvOTNfW9a5U3mth
qjNJjkVN
-----END PRIVATE KEY-----
    `
    testPubkey = `
-----BEGIN PUBLIC KEY-----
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
d7I9IbCD
-----END PUBLIC KEY-----
`

    testPrikeyEn = `
-----BEGIN ENCRYPTED PRIVATE KEY-----
MIGjMF8GCSqGSIb3DQEFDTBSMDEGCSqGSIb3DQEFDDAkBBAVlAjjdQ7nzqLThPKC
y3tqAgInEDAMBggqhkiG9w0CCQUAMB0GCWCGSAFlAwQBKgQQ1SaL0mdCL8/UiQLv
EEvRGwRAZNE9QCdKdSeeL0yRC7eH8VXNKnAJWk62KxG8QV34YdETEFobjhsgm74N
M2mR51OAApH716InAVFFuI7L7Oe1mg==
-----END ENCRYPTED PRIVATE KEY-----
    `
    testPubkeyEn = `
-----BEGIN PUBLIC KEY-----
MIIHsjALBglghkgBZQMEAxIDggehAA26Fp2AYYTmxSGrSMN5MvtO8lCHK9vUv5Sw
QRDXE7TBBqRhzeS4yldsa7vLjMePAwGNsQ8fCbIo21E9jUtwtPAm/V6fzruqq9zD
HRb7OwxCV2L7leSqGm7xPUhdbRpqvmdW5YXmnPC43y+dEbIvnjoujtBOv8fz5f4R
pMwsuxrOZnxv8rl01XVn/6dbRQ/Vu1fm26i/ufiNhMZvQuL8QWhHab+ScfpCoafD
oHnQzsPaKF9GonmyNhc5qjgMSE7XEGGygPbpshirsStsknGmQfDGUVRTVFYxGB1m
4rbwgJBWghMN8ZFPSGHsZTNUUXpyoNXVkEFgpXppsWtQflHAUo5r4i4UE/YMRW5j
TTh9YZCwPPLYjHrEnKGt/71DbwOz4Mr8LZn9NMk1mOHfOATjNtseboKq055kOxmh
HhPlb69tbN+eXEkhGZxsn+/gy8oOpk5CLYcgEY32FLxpdlyFRWeRdmQgSmK+QjdV
c/LKQyfRkYfAruoRPEx8404XndFY/0fd27XlSm08SOq6DU46Dv2HXIAD9Zuz/ep/
pKeERhJXoX+5jHS71Dri5QVhfeUaaapBNxaBij0GLSli0JPlIabhttmGuDDstgHn
tC1gh5FpZ9xUxWXT6iuYYXDmFU1AbilOO9FppvzkwlelOz0esY60JTQWtWqHmKg0
o4D8qexRZ5Yol0IZtff92/FONDjqOnp49+PeXpxg1LNIVfiVyIh0OqD22VU4feVX
C4ZuB+xcGmPTDP3y7xMDdY+909/v5xSrcwNlkgMEtI7+4hxbcPzc/jrztw5SFHa+
6bse+HWNKuHTYficgNPb+E11AjIG7nLjZlrbeq8tsCvyW2ZML/uPIe0ZrVZLVZXg
X5+ytSC9/9nV5w4aruXTIvyy/HdGlUTOUvTmaviE8ZZjo7/Ql/Sv7B8ejx+zcS/p
0pTik2E/wenSzgD9MCsZa1eZ+bBlvWr/h1UqWxRPcYqlKfq019wBehp11vL+cuSX
sGGdSWwn1ygIvxHxSsGOij8A2Zl+F9EpdEQSaeEtxx89146Hu1r1c7vOS+icP59D
X9UZCSlXdEdSIhxjs7u9OWhUxFN2TL6QZ2NvLBU9vDdZU3uxx67SlpNcqjY0/VQ3
xO1fk/nfJuyjpQDVeskbhnObDSe9PjA3uJmsp5u4p7GI+MUbVkx1fDEyFOXQCwZI
ZIV4CBUTeiX2Z/7Uwqaecg4UZ7fq4XTOed3sAcUhDiN7VuuXTNU0Gy/YHFlA4dG6
UfSoTM4hKNOR3vkCuDKNar1v9MyplJlydG8bcTF4FS+CuiZ3IJ/nNhcUCc1M1Ybj
YRMdBNGiPQ102x1AaseIwTSZQq9pkFPuGNveJwIQ5GAQsKq74wAl0mPpx4S+kqfH
HPgRpsaIntClki9Dn9dr+jVq7L/yrM/pYYNgyEkW+SNrQ5S/8dZQuCvTog3w1Fwx
UcT0d4Ut5snGHYQmi2PNDxbsEiwIIE3F+NvWceXiBoCScNNGGpAqOnozI1iBIx94
+ecytZvZNVMDajVfODKM7T9iUfESpUNE8XYdp+Zu9CauS70lOBquvgRVX1GRHRAA
1AiHeh8Uc1gE2SpknEscAZwb22FZ3paShV2UzJjIacpXFyPaC8U3nVB0nSagTFf8
TffD5td50aLSfRZsBMqodAxvJJ591VT/lqL82RalpzyTdnvvocWXqFvdFPtJshMZ
ML3kgxaiuEugV+81BH0AdFYz3aOqpWYO5uRo763OvUfryWh/ZgDAS8CPEoV8mX2M
+9A7mPAZVTWQckGO9yPHD9/FVb3CjClCKaRHMvrva76OuiqdSXNAA0K3J/zt+wiC
HQKFdXHjVanzDYQBg6ltSds67CE7C2kNWLb82I3YQneVHGvH5w3Rf2PmrmvT122l
7GqRLfOIZE9Mdq8K3khA52o3hXPftPUKJCHauC3FERt3BDXhuq07cJcL9FsCYrFS
05231Y6aoh/1AHrnUg4SI/wXlvB7uJOSTOM0CoBZiufdpP5ZNnH7ffEQz2WM2gYo
4a9VZsoAb/4K6qzk+YElsCUZtbqQM/Ri69RRJmccfCKfntxQaopMg5Yu8r9s0Olu
P7KiO6v5VErsS9gLF8ZB8R2cxverkV30edsaOZp368vt5kobOcczx+vQk4qCFR99
7reF53eu4dB2hJQ9OwPiCTmtSvxdc1gA6M6/rDeppsjzj6T3hhAiZ44gRzxNeoGz
iGywiTm2rKB0djQ+fapj3kDiBhNpbgbx3yLc7Hhl3jWAT9iG8QUwYRxyIcIHWytK
2ty6EH+kWiMxLPwab8rRx9w7sTqh5E3+UMEQrRqbfJP1zb4rcsH8Zpd0K0GOe+Eo
Ale3CcCI1F657wtTfHBuTguK4IgHk95Ly0R19nIyilJAZy26ugHnqLGSWAPgxvWt
GSLu+fJ0AW3jyOUA9PZdz0HoyHNKK8b6iNwaHrlEjFq0pv6E7rZH1dlKAoP2CnyW
8p76c2kfU49d7GX2Oy699vlRscYtp8IwfOhWvJz1CBG1FMeEwkr8raCwdpV0T6yT
Eqw4knmv7qepX3XvCYxsLU6rczoV3JhBe/E01qweu0/rM9hp5lUwZ8GRTzRmwzVE
F667QGfH
-----END PUBLIC KEY-----
    `
)

func testMLDSASign(t *testing.T, opts *Options) {
    assertTrue := cryptobin_test.AssertTrueT(t)
    assertNoError := cryptobin_test.AssertNoErrorT(t)
    assertNotEmpty := cryptobin_test.AssertNotEmptyT(t)

    data := []byte("test-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-pass3333333333333333333333333333333333333333333333333333test-pa2222222222222222222222222222222222222222222sstest-passt111111111111111111111111111111111est-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passt-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-passtest-pass")

    hashed := FromBytes(data).
        FromPrivateKey([]byte(testPrikey)).
        WithOptions(opts).
        Sign()
    hashedData := hashed.ToBase64String()

    assertNoError(hashed.Error(), "MLDSASign-Sign")
    assertNotEmpty(hashedData, "MLDSASign-Sign")

    // ===

    dehashed := FromBase64String(hashedData).
        FromPublicKey([]byte(testPubkey)).
        WithOptions(opts).
        Verify(data)
    dehashedVerify := dehashed.ToVerify()

    assertNoError(dehashed.Error(), "MLDSASign-Verify")
    assertTrue(dehashedVerify, "MLDSASign-Verify")
}

func Test_MLDSASign(t *testing.T) {
    ctx := "ase3ertygfa1"

    optses := []*Options{
        &Options{
            Context: ctx,
        },
    }

    i := 1
    for _, opts := range optses {
        t.Run(fmt.Sprintf("MLDSA index %d", i), func(t *testing.T) {
            testMLDSASign(t, opts)
        })

        i += 1
    }
}

// > go test -v -run 'Test_CreateKey' . -timeout=60m
func Test_CreateKey(t *testing.T) {
    assertNotEmpty := cryptobin_test.AssertNotEmptyT(t)
    assertNoError := cryptobin_test.AssertNoErrorT(t)

    obj := New().GenerateKey()

    objPriKey := obj.CreatePrivateKey()
    priKey := objPriKey.ToKeyString()

    assertNoError(objPriKey.Error(), "CreateKey-priKey")
    assertNotEmpty(priKey, "CreateKey-priKey")

    objPriKeyEn := obj.CreatePrivateKeyWithPassword("123", "AES256CBC", "SHA256")
    priKeyEn := objPriKeyEn.ToKeyString()

    assertNoError(objPriKeyEn.Error(), "CreateKey-priKeyEn")
    assertNotEmpty(priKeyEn, "CreateKey-priKeyEn")

    objPubKey := obj.CreatePublicKey()
    pubKey := objPubKey.ToKeyString()

    assertNoError(objPubKey.Error(), "CreateKey-pubKey")
    assertNotEmpty(pubKey, "CreateKey-pubKey")

    // t.Errorf("prikeypem: %s \n, pubkeypem: %s \n", priKeyEn, pubKey)
}

// > go test -v -run 'Test_CheckKeyPair' . -timeout=60m
func Test_CheckKeyPair(t *testing.T) {
    assertTrue := cryptobin_test.AssertTrueT(t)
    assertNoError := cryptobin_test.AssertNoErrorT(t)

    check := New().
        FromPublicKey([]byte(testPubkey)).
        FromPrivateKey([]byte(testPrikey))
    checkData := check.CheckKeyPair()

    assertNoError(check.Error(), "CheckKeyPair")
    assertTrue(checkData, "CheckKeyPair")

    // ==========

    checkEn := New().
        FromPublicKey([]byte(testPubkeyEn)).
        FromPrivateKeyWithPassword([]byte(testPrikeyEn), "123")
    checkDataEn := checkEn.CheckKeyPair()

    assertNoError(checkEn.Error(), "CheckKeyPair-EnPri")
    assertTrue(checkDataEn, "CheckKeyPair-EnPri")
}

func Test_MakePublicKey(t *testing.T) {
    assertEqual := cryptobin_test.AssertEqualT(t)
    assertNoError := cryptobin_test.AssertNoErrorT(t)

    ed := New().FromPrivateKey([]byte(testPrikey))
    newPubkey := ed.MakePublicKey().
        CreatePublicKey().
        GetPublicKey()

    checkPubkey := New().
        FromPublicKey([]byte(testPubkey)).
        GetPublicKey()

    assertNoError(ed.Error(), "MakePublicKey")
    assertEqual(true, checkPubkey.Equal(newPubkey), "MakePublicKey")
}

func Test_CheckKeyString(t *testing.T) {
    ed := New().GenerateKey()

    priString := ed.GetPrivateKeySeed()
    pubString := ed.GetPublicKeyEncoding()

    cryptobin_test.NotEmpty(t, priString)
    cryptobin_test.NotEmpty(t, pubString)

    pri := New().FromPrivateKeySeed(priString).GetPrivateKey()
    pub := New().FromPublicKeyEncoding(pubString).GetPublicKey()

    cryptobin_test.Equal(t, ed.GetPrivateKey(), pri)
    cryptobin_test.Equal(t, ed.GetPublicKey(), pub)
}
