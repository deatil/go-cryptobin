package saferpls

import (
    "strconv"
    "crypto/cipher"

    "github.com/deatil/go-cryptobin/tool/alias"
)

const BlockSize = 16

type KeySizeError int

func (k KeySizeError) Error() string {
    return "go-cryptobin/saferpls: invalid key size " + strconv.Itoa(int(k))
}

type saferplsCipher struct {
    lKey   [33 * 16]byte
    kBytes uint32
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

    c := new(saferplsCipher)
    c.expandKey(key)

    return c, nil
}

func (this *saferplsCipher) BlockSize() int {
    return BlockSize
}

func (this *saferplsCipher) Encrypt(dst, src []byte) {
    if len(src) < BlockSize {
        panic("go-cryptobin/saferpls: input not full block")
    }

    if len(dst) < BlockSize {
        panic("go-cryptobin/saferpls: output not full block")
    }

    if alias.InexactOverlap(dst[:BlockSize], src[:BlockSize]) {
        panic("go-cryptobin/saferpls: invalid buffer overlap")
    }

    encSrc := bytesToUint32s(src)
    encDst := make([]uint32, len(encSrc))

    this.encrypt(encDst, encSrc)

    resBytes := uint32sToBytes(encDst)
    copy(dst, resBytes)
}

func (this *saferplsCipher) Decrypt(dst, src []byte) {
    if len(src) < BlockSize {
        panic("go-cryptobin/saferpls: input not full block")
    }

    if len(dst) < BlockSize {
        panic("go-cryptobin/saferpls: output not full block")
    }

    if alias.InexactOverlap(dst[:BlockSize], src[:BlockSize]) {
        panic("go-cryptobin/saferpls: invalid buffer overlap")
    }

    encSrc := bytesToUint32s(src)
    encDst := make([]uint32, len(encSrc))

    this.decrypt(encDst, encSrc)

    resBytes := uint32sToBytes(encDst)
    copy(dst, resBytes)
}

func (this *saferplsCipher) encrypt(dst []uint32, src []uint32) {
    bs := get_block(src)
    blk := uint32sToBytes(bs)

    lKey := this.lKey[:]
    kBytes := this.kBytes
    
    do_fr(blk, lKey[0:]);   do_fr(blk, lKey[32:]) 
    do_fr(blk, lKey[64:]);  do_fr(blk, lKey[96:]) 
    do_fr(blk, lKey[128:]); do_fr(blk, lKey[160:]) 
    do_fr(blk, lKey[192:]); do_fr(blk, lKey[224:]) 
    
    if kBytes > 16 { 
        do_fr(blk, lKey[256:]); do_fr(blk, lKey[288:]) 
        do_fr(blk, lKey[320:]); do_fr(blk, lKey[352:]) 
    } 
    
    if kBytes > 24 { 
        do_fr(blk, lKey[384:]); do_fr(blk, lKey[416:]) 
        do_fr(blk, lKey[448:]); do_fr(blk, lKey[480:]) 
    } 
    
    kp := lKey[16 * kBytes:]
    
    blk[ 0] ^= kp[ 0]; blk[ 1] += kp[ 1] 
    blk[ 2] += kp[ 2]; blk[ 3] ^= kp[ 3] 
    blk[ 4] ^= kp[ 4]; blk[ 5] += kp[ 5] 
    blk[ 6] += kp[ 6]; blk[ 7] ^= kp[ 7] 
    blk[ 8] ^= kp[ 8]; blk[ 9] += kp[ 9] 
    blk[10] += kp[10]; blk[11] ^= kp[11] 
    blk[12] ^= kp[12]; blk[13] += kp[13] 
    blk[14] += kp[14]; blk[15] ^= kp[15]

    out := bytesToUint32s(blk)
    out2 := put_block(out)

    copy(dst, out2)
}

func (this *saferplsCipher) decrypt(dst []uint32, src []uint32) {
    bs := get_block(src)
    blk := uint32sToBytes(bs)

    lKey := this.lKey[:]
    kBytes := this.kBytes
    
    kp := lKey[16 * kBytes:]
    
    blk[ 0] ^= kp[ 0]; blk[ 1] -= kp[ 1] 
    blk[ 2] -= kp[ 2]; blk[ 3] ^= kp[ 3] 
    blk[ 4] ^= kp[ 4]; blk[ 5] -= kp[ 5] 
    blk[ 6] -= kp[ 6]; blk[ 7] ^= kp[ 7] 
    blk[ 8] ^= kp[ 8]; blk[ 9] -= kp[ 9] 
    blk[10] -= kp[10]; blk[11] ^= kp[11] 
    blk[12] ^= kp[12]; blk[13] -= kp[13] 
    blk[14] -= kp[14]; blk[15] ^= kp[15] 
    
    if kBytes > 24 { 
        do_ir(blk, lKey[480:]); do_ir(blk, lKey[448:]) 
        do_ir(blk, lKey[416:]); do_ir(blk, lKey[384:]) 
    } 
    
    if kBytes > 16 { 
        do_ir(blk, lKey[352:]); do_ir(blk, lKey[320:]) 
        do_ir(blk, lKey[288:]); do_ir(blk, lKey[256:]) 
    } 
    
    do_ir(blk, lKey[224:]); do_ir(blk, lKey[192:]) 
    do_ir(blk, lKey[160:]); do_ir(blk, lKey[128:]) 
    do_ir(blk, lKey[96:]);  do_ir(blk, lKey[64:]) 
    do_ir(blk, lKey[32:]);  do_ir(blk, lKey) 
    
    out := bytesToUint32s(blk)
    out2 := put_block(out)

    copy(dst, out2)
}

func (this *saferplsCipher) expandKey(key []byte) {
    var by byte
    var lk [33]byte
    var i, j, k, l, m uint32

    keylen := len(key) * 8
    keys := bytesToUint32s(key)

    x := get_key(keys, keylen)
    xx := uint32sToBytes(x)
    copy(lk[0:], xx)

    kBytes := uint32(keylen) / 8
    lk[kBytes] = 0
 
    for i = 0; i < kBytes; i++ { 
        lk[kBytes] ^= lk[i]
        this.lKey[i] = lk[i]
    } 
 
    for i = 0; i < kBytes; i++ { 
        for j = 0; j <= kBytes; j++ { 
            by = lk[j]
            lk[j] = by << 3 | by >> 5
        } 
 
        k = 17 * i + 35
        l = 16 * i + 16
        m = i + 1
 
        if i < 16 { 
            for j = 0; j < 16; j++ { 
                this.lKey[l + j] = lk[m] + expf[expf[(k + j) & 255]]

                if m == kBytes {
                    m = 0
                } else {
                    m = m + 1
                }
            } 
        } else { 
            for j = 0; j < 16; j++ { 
                this.lKey[l + j] = lk[m] + expf[(k + j) & 255]
 
                if m == kBytes {
                    m = 0
                } else {
                    m = m + 1
                }
            } 
        } 
    }

    this.kBytes = kBytes
}

