package e2

import (
    "fmt"
    "crypto/cipher"

    "github.com/deatil/go-cryptobin/tool/alias"
)

const BlockSize = 16

type KeySizeError int

func (k KeySizeError) Error() string {
    return fmt.Sprintf("go-cryptobin/e2: invalid key size %d", int(k))
}

type e2Cipher struct {
    key [72]uint32
}

// NewCipher creates and returns a new cipher.Block.
func NewCipher(key []byte) (cipher.Block, error) {
    k := len(key)
    switch k {
        case 16, 24, 32:
            break
        default:
            return nil, KeySizeError(k)
    }

    c := new(e2Cipher)
    c.expandKey(key)

    return c, nil
}

func (this *e2Cipher) BlockSize() int {
    return BlockSize
}

func (this *e2Cipher) Encrypt(dst, src []byte) {
    if len(src) < BlockSize {
        panic("go-cryptobin/e2: input not full block")
    }

    if len(dst) < BlockSize {
        panic("go-cryptobin/e2: output not full block")
    }

    if alias.InexactOverlap(dst[:BlockSize], src[:BlockSize]) {
        panic("go-cryptobin/e2: invalid buffer overlap")
    }

    encSrc := bytesToUint32s(src)
    encDst := make([]uint32, len(encSrc))

    this.encrypt(encDst, encSrc)

    resBytes := uint32sToBytes(encDst)
    copy(dst, resBytes)
}

func (this *e2Cipher) Decrypt(dst, src []byte) {
    if len(src) < BlockSize {
        panic("go-cryptobin/e2: input not full block")
    }

    if len(dst) < BlockSize {
        panic("go-cryptobin/e2: output not full block")
    }

    if alias.InexactOverlap(dst[:BlockSize], src[:BlockSize]) {
        panic("go-cryptobin/e2: invalid buffer overlap")
    }

    encSrc := bytesToUint32s(src)
    encDst := make([]uint32, len(encSrc))

    this.decrypt(encDst, encSrc)

    resBytes := uint32sToBytes(encDst)
    copy(dst, resBytes)
}

func (this *e2Cipher) expandKey(key []byte) {
    var lk [8]uint32
    var v [2]uint32
    var lout [8]uint32
    var i, j, k uint32

    inKey := bytesToUint32s(key)
    keyLen := uint32(len(key) * 8)

    v[0] = bswap(v_0)
    v[1] = bswap(v_1)

    for i = 0; i < 4; i++ {
        lk[i] = io_swap(inKey[i])
    }

    switch keyLen {
    case 128:
        lk[4] = io_swap(k2_0)
        lk[5] = io_swap(k2_1)
        lk[6] = io_swap(k3_0)
        lk[7] = io_swap(k3_1)
    case 192:
        lk[4] = io_swap(inKey[4])
        lk[5] = io_swap(inKey[5])
        lk[6] = io_swap(k3_0)
        lk[7] = io_swap(k3_1)
    case 256:
        lk[4] = io_swap(inKey[4])
        lk[5] = io_swap(inKey[5])
        lk[6] = io_swap(inKey[6])
        lk[7] = io_swap(inKey[7])
    }

    g_fun(&lk, &lout, &v)
    keyBytes := uint32sToBytes(this.key[:])

    for i = 0; i < 8; i++ {
        g_fun(&lk, &lout, &v)
        loutBytes := uint32sToBytes(lout[:])

        for j = 0; j < 4; j++ {
            // this is complex because of a byte swap in each 32 bit output word
            k = 2 * (48 - 16 * j + 2 * (i / 2) - i % 2)

            keyBytes[k+3] = loutBytes[j]
            keyBytes[k+2] = loutBytes[j+16]

            keyBytes[k+19] = loutBytes[j+8]
            keyBytes[k+18] = loutBytes[j+24]

            keyBytes[k+131] = loutBytes[j+4]
            keyBytes[k+130] = loutBytes[j+20]

            keyBytes[k+147] = loutBytes[j+12]
            keyBytes[k+146] = loutBytes[j+28]
        }
    }

    lKey := bytesToUint32s(keyBytes)

    for i = 52; i < 60; i++ {
        lKey[i] |= 1
        lKey[i+12] = mod_inv(lKey[i])
    }

    for i = 0; i < 48; i += 4 {
        bp2_fun(&lKey[i], &lKey[i+1])
    }

    copy(this.key[:], lKey)
}

func (this *e2Cipher) encrypt(dst []uint32, src []uint32) {
    var a, b, c, d uint32
    var out_blk [4]uint32

    key := this.key

    p := io_swap(src[0])
    q := io_swap(src[1])
    r := io_swap(src[2])
    s := io_swap(src[3])

    p ^= key[48]
    q ^= key[49]
    r ^= key[50]
    s ^= key[51]

    p *= key[52]
    q *= key[53]
    r *= key[54]
    s *= key[55]

    bp_fun(&a, &b, &c, &d, p, q, r, s)

    f_fun(&a, &b, c, d, key[0:])
    f_fun(&c, &d, a, b, key[4:])
    f_fun(&a, &b, c, d, key[8:])
    f_fun(&c, &d, a, b, key[12:])
    f_fun(&a, &b, c, d, key[16:])
    f_fun(&c, &d, a, b, key[20:])
    f_fun(&a, &b, c, d, key[24:])
    f_fun(&c, &d, a, b, key[28:])
    f_fun(&a, &b, c, d, key[32:])
    f_fun(&c, &d, a, b, key[36:])
    f_fun(&a, &b, c, d, key[40:])
    f_fun(&c, &d, a, b, key[44:])

    ibp_fun(&p, &q, &r, &s, a, b, c, d)

    p *= key[68]
    q *= key[69]
    r *= key[70]
    s *= key[71]
    p ^= key[60]
    q ^= key[61]
    r ^= key[62]
    s ^= key[63]

    out_blk[0] = io_swap(p)
    out_blk[1] = io_swap(q)
    out_blk[2] = io_swap(r)
    out_blk[3] = io_swap(s)

    copy(dst[0:], out_blk[:])
}

func (this *e2Cipher) decrypt(dst []uint32, src []uint32) {
    var a, b, c, d uint32
    var out_blk [4]uint32

    key := this.key

    p := io_swap(src[0])
    q := io_swap(src[1])
    r := io_swap(src[2])
    s := io_swap(src[3])

    p ^= key[60]
    q ^= key[61]
    r ^= key[62]
    s ^= key[63]

    p *= key[56]
    q *= key[57]
    r *= key[58]
    s *= key[59]

    bp_fun(&a, &b, &c, &d, p, q, r, s)

    f_fun(&a, &b, c, d, key[44:])
    f_fun(&c, &d, a, b, key[40:])

    f_fun(&a, &b, c, d, key[36:])
    f_fun(&c, &d, a, b, key[32:])

    f_fun(&a, &b, c, d, key[28:])
    f_fun(&c, &d, a, b, key[24:])

    f_fun(&a, &b, c, d, key[20:])
    f_fun(&c, &d, a, b, key[16:])

    f_fun(&a, &b, c, d, key[12:])
    f_fun(&c, &d, a, b, key[8:])

    f_fun(&a, &b, c, d, key[4:])
    f_fun(&c, &d, a, b, key[0:])

    ibp_fun(&p, &q, &r, &s, a, b, c, d)

    p *= key[64]
    q *= key[65]
    r *= key[66]
    s *= key[67]

    p ^= key[48]
    q ^= key[49]
    r ^= key[50]
    s ^= key[51]

    out_blk[0] = io_swap(p)
    out_blk[1] = io_swap(q)
    out_blk[2] = io_swap(r)
    out_blk[3] = io_swap(s)

    copy(dst[0:], out_blk[:])
}
