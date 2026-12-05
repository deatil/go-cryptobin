package saferplus

import (
    "strconv"
    "crypto/cipher"

    "github.com/deatil/go-cryptobin/tool/alias"
)

const BlockSize = 16

type KeySizeError int

func (k KeySizeError) Error() string {
    return "go-cryptobin/saferplus: invalid key size " + strconv.Itoa(int(k))
}

type saferplusCipher struct {
    key    [][16]byte
    rounds int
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

    c := new(saferplusCipher)
    c.expandKey(key)

    return c, nil
}

func (this *saferplusCipher) BlockSize() int {
    return BlockSize
}

func (this *saferplusCipher) Encrypt(dst, src []byte) {
    if len(src) < BlockSize {
        panic("go-cryptobin/saferplus: input not full block")
    }

    if len(dst) < BlockSize {
        panic("go-cryptobin/saferplus: output not full block")
    }

    if alias.InexactOverlap(dst[:BlockSize], src[:BlockSize]) {
        panic("go-cryptobin/saferplus: invalid buffer overlap")
    }

    this.encrypt(dst, src)
}

func (this *saferplusCipher) Decrypt(dst, src []byte) {
    if len(src) < BlockSize {
        panic("go-cryptobin/saferplus: input not full block")
    }

    if len(dst) < BlockSize {
        panic("go-cryptobin/saferplus: output not full block")
    }

    if alias.InexactOverlap(dst[:BlockSize], src[:BlockSize]) {
        panic("go-cryptobin/saferplus: invalid buffer overlap")
    }

    this.decrypt(dst, src)
}

func (this *saferplusCipher) encrypt(ct, pt []byte) {
    var b = make([]byte, 16)
    var x int

    /* do eight rounds */
    for x = 0; x < 16; x++ {
        b[x] = pt[x]
    }

    this.ROUND(b,  0);  LT(b, ct)
    this.ROUND(ct, 2);  LT(ct, b)
    this.ROUND(b,  4);  LT(b, ct)
    this.ROUND(ct, 6);  LT(ct, b)
    this.ROUND(b,  8);  LT(b, ct)
    this.ROUND(ct, 10); LT(ct, b)
    this.ROUND(b,  12); LT(b, ct)
    this.ROUND(ct, 14); LT(ct, b)

    /* 192-bit key? */
    if this.rounds > 8 {
        this.ROUND(b, 16);  LT(b, ct)
        this.ROUND(ct, 18); LT(ct, b)
        this.ROUND(b, 20);  LT(b, ct)
        this.ROUND(ct, 22); LT(ct, b)
    }

    /* 256-bit key? */
    if this.rounds > 12 {
        this.ROUND(b, 24);  LT(b, ct)
        this.ROUND(ct, 26); LT(ct, b)
        this.ROUND(b, 28);  LT(b, ct)
        this.ROUND(ct, 30); LT(ct, b)
    }

    ct[0] = b[0] ^ this.key[this.rounds*2][0]
    ct[1] = (b[1] + this.key[this.rounds*2][1]) & 255
    ct[2] = (b[2] + this.key[this.rounds*2][2]) & 255
    ct[3] = b[3] ^ this.key[this.rounds*2][3]
    ct[4] = b[4] ^ this.key[this.rounds*2][4]
    ct[5] = (b[5] + this.key[this.rounds*2][5]) & 255
    ct[6] = (b[6] + this.key[this.rounds*2][6]) & 255
    ct[7] = b[7] ^ this.key[this.rounds*2][7]
    ct[8] = b[8] ^ this.key[this.rounds*2][8]
    ct[9] = (b[9] + this.key[this.rounds*2][9]) & 255
    ct[10] = (b[10] + this.key[this.rounds*2][10]) & 255
    ct[11] = b[11] ^ this.key[this.rounds*2][11]
    ct[12] = b[12] ^ this.key[this.rounds*2][12]
    ct[13] = (b[13] + this.key[this.rounds*2][13]) & 255
    ct[14] = (b[14] + this.key[this.rounds*2][14]) & 255
    ct[15] = b[15] ^ this.key[this.rounds*2][15]
}

func (this *saferplusCipher) decrypt(pt, ct []byte) {
    var b = make([]byte, 16)
    var x int

    /* do eight rounds */
    b[0] = ct[0] ^ this.key[this.rounds*2][0]
    b[1] = (ct[1] - this.key[this.rounds*2][1]) & 255
    b[2] = (ct[2] - this.key[this.rounds*2][2]) & 255
    b[3] = ct[3] ^ this.key[this.rounds*2][3]
    b[4] = ct[4] ^ this.key[this.rounds*2][4]
    b[5] = (ct[5] - this.key[this.rounds*2][5]) & 255
    b[6] = (ct[6] - this.key[this.rounds*2][6]) & 255
    b[7] = ct[7] ^ this.key[this.rounds*2][7]
    b[8] = ct[8] ^ this.key[this.rounds*2][8]
    b[9] = (ct[9] - this.key[this.rounds*2][9]) & 255
    b[10] = (ct[10] - this.key[this.rounds*2][10]) & 255
    b[11] = ct[11] ^ this.key[this.rounds*2][11]
    b[12] = ct[12] ^ this.key[this.rounds*2][12]
    b[13] = (ct[13] - this.key[this.rounds*2][13]) & 255
    b[14] = (ct[14] - this.key[this.rounds*2][14]) & 255
    b[15] = ct[15] ^ this.key[this.rounds*2][15]

    /* 256-bit key? */
    if this.rounds > 12 {
        iLT(b, pt); this.iROUND(pt, 30)
        iLT(pt, b); this.iROUND(b, 28)
        iLT(b, pt); this.iROUND(pt, 26)
        iLT(pt, b); this.iROUND(b, 24)
    }

    /* 192-bit key? */
    if this.rounds > 8 {
        iLT(b, pt); this.iROUND(pt, 22)
        iLT(pt, b); this.iROUND(b, 20)
        iLT(b, pt); this.iROUND(pt, 18)
        iLT(pt, b); this.iROUND(b, 16)
    }

    iLT(b, pt); this.iROUND(pt, 14)
    iLT(pt, b); this.iROUND(b, 12)
    iLT(b, pt); this.iROUND(pt,10)
    iLT(pt, b); this.iROUND(b, 8)
    iLT(b, pt); this.iROUND(pt,6)
    iLT(pt, b); this.iROUND(b, 4)
    iLT(b, pt); this.iROUND(pt,2)
    iLT(pt, b); this.iROUND(b, 0)

    for x = 0; x < 16; x++ {
        pt[x] = b[x]
    }
}

func (this *saferplusCipher) expandKey(key []byte) {
    var x, z int
    var y byte
    var t [33]byte

    keylen := len(key)

    /* 128 bit key version */
    if (keylen == 16) {
        /* copy key into t */
        y = 0
        for x = 0; x < 16; x++ { 
            t[x] = key[x]
            y ^= key[x]
        }
        t[16] = y

        this.key = make([][16]byte, 17)
  
        /* make round keys */
        for x = 0; x < 16; x++ {
            this.key[0][x] = t[x]
        }
  
        /* make the 16 other keys as a transformation of the first key */
        for x = 1; x < 17; x++ {
            /* rotate 3 bits each */
            for y = 0; y < 17; y++ {
                t[y] = ((t[y]<<3)|(t[y]>>5)) & 255
            }
  
            /* select and add */
            z = x
            for y = 0; y < 16; y++ {
                this.key[x][y] = (t[z] + safer_bias[x-1][y]) & 255

                z++
                if z == 17 { 
                    z = 0
                }
            }
        }

        this.rounds = 8
     } else if (keylen == 24) {
        /* copy key into t */
        y = 0
        for x = 0; x < 24; x++ { 
            t[x] = key[x]
            y ^= key[x]
        }

        t[24] = y;

        this.key = make([][16]byte, 25)

        /* make round keys */
        for x = 0; x < 16; x++ {
            this.key[0][x] = t[x]
        }
  
        for x = 1; x < 25; x++ {
            /* rotate 3 bits each */
            for y = 0; y < 25; y++ {
                t[y] = ((t[y]<<3)|(t[y]>>5)) & 255
            }

            /* select and add */
            z = x;
            for y = 0; y < 16; y++ { 
                this.key[x][y] = (t[z] + safer_bias[x-1][y]) & 255
                z++
                if z == 25 { 
                    z = 0
                }
            }
        }
        this.rounds = 12
     } else {
        /* copy key into t */
        y = 0
        for x = 0; x < 32; x++ { 
            t[x] = key[x]
            y ^= key[x]
        }
        t[32] = y

        this.key = make([][16]byte, 33)

        /* make round keys */
        for x = 0; x < 16; x++ { 
            this.key[0][x] = t[x]
        }

        for x = 1; x < 33; x++ {
            /* rotate 3 bits each */
            for y = 0; y < 33; y++ {
                t[y] = ((t[y]<<3)|(t[y]>>5)) & 255
            }
            
            /* select and add */
            z = x
            for y = 0; y < 16; y++ {
                this.key[x][y] = (t[z] + safer_bias[x-1][y]) & 255
                z++
                if z == 33 { 
                    z = 0
                }
            }
        }
        this.rounds = 16
     }
}

func (this *saferplusCipher) ROUND(b []byte, i int)  {
    b[0]  = (safer_ebox[(b[0] ^ this.key[i][0]) & 255] + this.key[i+1][0]) & 255
    b[1]  = safer_lbox[(b[1] + this.key[i][1]) & 255] ^ this.key[i+1][1]        
    b[2]  = safer_lbox[(b[2] + this.key[i][2]) & 255] ^ this.key[i+1][2]        
    b[3]  = (safer_ebox[(b[3] ^ this.key[i][3]) & 255] + this.key[i+1][3]) & 255
    b[4]  = (safer_ebox[(b[4] ^ this.key[i][4]) & 255] + this.key[i+1][4]) & 255
    b[5]  = safer_lbox[(b[5] + this.key[i][5]) & 255] ^ this.key[i+1][5]        
    b[6]  = safer_lbox[(b[6] + this.key[i][6]) & 255] ^ this.key[i+1][6]        
    b[7]  = (safer_ebox[(b[7] ^ this.key[i][7]) & 255] + this.key[i+1][7]) & 255
    b[8]  = (safer_ebox[(b[8] ^ this.key[i][8]) & 255] + this.key[i+1][8]) & 255
    b[9]  = safer_lbox[(b[9] + this.key[i][9]) & 255] ^ this.key[i+1][9]        
    b[10] = safer_lbox[(b[10] + this.key[i][10]) & 255] ^ this.key[i+1][10]     
    b[11] = (safer_ebox[(b[11] ^ this.key[i][11]) & 255] + this.key[i+1][11]) & 255 
    b[12] = (safer_ebox[(b[12] ^ this.key[i][12]) & 255] + this.key[i+1][12]) & 255 
    b[13] = safer_lbox[(b[13] + this.key[i][13]) & 255] ^ this.key[i+1][13]     
    b[14] = safer_lbox[(b[14] + this.key[i][14]) & 255] ^ this.key[i+1][14]     
    b[15] = (safer_ebox[(b[15] ^ this.key[i][15]) & 255] + this.key[i+1][15]) & 255        
}

/* This is one inverse key application */
func (this *saferplusCipher) iROUND(b []byte, i int)  {
    b[0]  = safer_lbox[(b[0] - this.key[i+1][0]) & 255] ^ this.key[i][0]        
    b[1]  = (safer_ebox[(b[1] ^ this.key[i+1][1]) & 255] - this.key[i][1]) & 255
    b[2]  = (safer_ebox[(b[2] ^ this.key[i+1][2]) & 255] - this.key[i][2]) & 255
    b[3]  = safer_lbox[(b[3] - this.key[i+1][3]) & 255] ^ this.key[i][3]        
    b[4]  = safer_lbox[(b[4] - this.key[i+1][4]) & 255] ^ this.key[i][4]        
    b[5]  = (safer_ebox[(b[5] ^ this.key[i+1][5]) & 255] - this.key[i][5]) & 255
    b[6]  = (safer_ebox[(b[6] ^ this.key[i+1][6]) & 255] - this.key[i][6]) & 255
    b[7]  = safer_lbox[(b[7] - this.key[i+1][7]) & 255] ^ this.key[i][7]        
    b[8]  = safer_lbox[(b[8] - this.key[i+1][8]) & 255] ^ this.key[i][8]        
    b[9]  = (safer_ebox[(b[9] ^ this.key[i+1][9]) & 255] - this.key[i][9]) & 255
    b[10] = (safer_ebox[(b[10] ^ this.key[i+1][10]) & 255] - this.key[i][10]) & 255 
    b[11] = safer_lbox[(b[11] - this.key[i+1][11]) & 255] ^ this.key[i][11]     
    b[12] = safer_lbox[(b[12] - this.key[i+1][12]) & 255] ^ this.key[i][12]     
    b[13] = (safer_ebox[(b[13] ^ this.key[i+1][13]) & 255] - this.key[i][13]) & 255 
    b[14] = (safer_ebox[(b[14] ^ this.key[i+1][14]) & 255] - this.key[i][14]) & 255 
    b[15] = safer_lbox[(b[15] - this.key[i+1][15]) & 255] ^ this.key[i][15]
}

