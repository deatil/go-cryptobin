package saferpls

import (
    "encoding/binary"
)

func bytesToUint32s(b []byte) []uint32 {
    size := len(b) / 4
    dst := make([]uint32, size)

    for i := 0; i < size; i++ {
        j := i * 4
        dst[i] = binary.LittleEndian.Uint32(b[j:])
    }

    return dst
}

func uint32sToBytes(w []uint32) []byte {
    size := len(w) * 4
    dst := make([]byte, size)

    for i := 0; i < len(w); i++ {
        j := i * 4
        binary.LittleEndian.PutUint32(dst[j:], w[i])
    }

    return dst
}

func rotr(x, n uint32) uint32 {
    return (x >> n) | (x << (32 - n))
}

func rotl(x, n uint32) uint32 {
    return (x << n) | (x >> (32 - n))
}

func bswap(x uint32) uint32 {
    return (rotl(x, 8) & 0x00ff00ff | rotr(x, 8) & 0xff00ff00)
}

func io_swap(x uint32) uint32 {
    return bswap(x)
}

func get_block(in []uint32) []uint32 {
    x := make([]uint32, 4)
    x[0] = io_swap(in[3])
    x[1] = io_swap(in[2])
    x[2] = io_swap(in[1])
    x[3] = io_swap(in[0])
    return x
}

func put_block(in []uint32) []uint32 {
    x := make([]uint32, 4)
    x[3] = io_swap(in[0])
    x[2] = io_swap(in[1])
    x[1] = io_swap(in[2])
    x[0] = io_swap(in[3])
    return x
}

func get_key(in_key []uint32, len int) []uint32 {
    x := make([]uint32, 8)

    switch (len + 63) / 64 {
    case 2:
        x[0] = io_swap(in_key[3])
        x[1] = io_swap(in_key[2])
        x[2] = io_swap(in_key[1])
        x[3] = io_swap(in_key[0])
    case 3:
        x[0] = io_swap(in_key[5])
        x[1] = io_swap(in_key[4])
        x[2] = io_swap(in_key[3])
        x[3] = io_swap(in_key[2])
        x[4] = io_swap(in_key[1])
        x[5] = io_swap(in_key[0])
    case 4:
        x[0] = io_swap(in_key[7])
        x[1] = io_swap(in_key[6])
        x[2] = io_swap(in_key[5])
        x[3] = io_swap(in_key[4])
        x[4] = io_swap(in_key[3])
        x[5] = io_swap(in_key[2])
        x[6] = io_swap(in_key[1])
        x[7] = io_swap(in_key[0])
    }

    return x
}

func do_fr(x []byte, kp []byte) {   
    var t byte 
 
    x[ 0] = expf[x[ 0] ^ kp[ 0]] + kp[16]
    x[ 1] = logf[int(x[ 1]) + int(kp[ 1])] ^ kp[17]
    x[ 2] = logf[int(x[ 2]) + int(kp[ 2])] ^ kp[18]
    x[ 3] = expf[x[ 3] ^ kp[ 3]] + kp[19]
 
    x[ 4] = expf[x[ 4] ^ kp[ 4]] + kp[20]
    x[ 5] = logf[int(x[ 5]) + int(kp[ 5])] ^ kp[21]
    x[ 6] = logf[int(x[ 6]) + int(kp[ 6])] ^ kp[22]
    x[ 7] = expf[x[ 7] ^ kp[ 7]] + kp[23]
 
    x[ 8] = expf[x[ 8] ^ kp[ 8]] + kp[24]
    x[ 9] = logf[int(x[ 9]) + int(kp[ 9])] ^ kp[25]
    x[10] = logf[int(x[10]) + int(kp[10])] ^ kp[26]
    x[11] = expf[x[11] ^ kp[11]] + kp[27]
 
    x[12] = expf[x[12] ^ kp[12]] + kp[28]
    x[13] = logf[int(x[13]) + int(kp[13])] ^ kp[29]
    x[14] = logf[int(x[14]) + int(kp[14])] ^ kp[30]
    x[15] = expf[x[15] ^ kp[15]] + kp[31]
 
    x[ 1] += x[ 0]; x[ 0] += x[ 1] 
    x[ 3] += x[ 2]; x[ 2] += x[ 3] 
    x[ 5] += x[ 4]; x[ 4] += x[ 5] 
    x[ 7] += x[ 6]; x[ 6] += x[ 7] 
    x[ 9] += x[ 8]; x[ 8] += x[ 9] 
    x[11] += x[10]; x[10] += x[11] 
    x[13] += x[12]; x[12] += x[13] 
    x[15] += x[14]; x[14] += x[15] 
 
    x[ 7] += x[ 0]; x[ 0] += x[ 7] 
    x[ 1] += x[ 2]; x[ 2] += x[ 1] 
    x[ 3] += x[ 4]; x[ 4] += x[ 3] 
    x[ 5] += x[ 6]; x[ 6] += x[ 5] 
    x[11] += x[ 8]; x[ 8] += x[11] 
    x[ 9] += x[10]; x[10] += x[ 9] 
    x[15] += x[12]; x[12] += x[15] 
    x[13] += x[14]; x[14] += x[13] 
 
    x[ 3] += x[ 0]; x[ 0] += x[ 3] 
    x[15] += x[ 2]; x[ 2] += x[15] 
    x[ 7] += x[ 4]; x[ 4] += x[ 7] 
    x[ 1] += x[ 6]; x[ 6] += x[ 1] 
    x[ 5] += x[ 8]; x[ 8] += x[ 5] 
    x[13] += x[10]; x[10] += x[13] 
    x[11] += x[12]; x[12] += x[11] 
    x[ 9] += x[14]; x[14] += x[ 9] 
 
    x[13] += x[ 0]; x[ 0] += x[13] 
    x[ 5] += x[ 2]; x[ 2] += x[ 5] 
    x[ 9] += x[ 4]; x[ 4] += x[ 9] 
    x[11] += x[ 6]; x[ 6] += x[11] 
    x[15] += x[ 8]; x[ 8] += x[15] 
    x[ 1] += x[10]; x[10] += x[ 1] 
    x[ 3] += x[12]; x[12] += x[ 3] 
    x[ 7] += x[14]; x[14] += x[ 7] 
 
    t = x[0]; x[0] = x[14]; x[14] = x[12]; x[12] = x[10]; x[10] = x[2] 
    x[2] = x[8]; x[8] = x[4]; x[4] = t 
 
    t = x[1]; x[1] = x[7]; x[7] = x[11]; x[11] = x[5]; x[5] = x[13]; x[13] = t 
    
    t = x[15]; x[15] = x[3]; x[3] = t 
} 
 
func do_ir(x []byte, kp []byte) {
    var t byte 
 
    t = x[3]; x[3] = x[15]; x[15] = t

    t = x[13]; x[13] = x[5]; x[5] = x[11]; x[11] = x[7]; x[7] = x[1]; x[1] = t

    t = x[4]; x[4] = x[8]; x[8] = x[2]; x[2] = x[10] 
    x[10] = x[12]; x[12] = x[14]; x[14] = x[0]; x[0] = t

    x[14] -= x[ 7]; x[ 7] -= x[14] 
    x[12] -= x[ 3]; x[ 3] -= x[12] 
    x[10] -= x[ 1]; x[ 1] -= x[10] 
    x[ 8] -= x[15]; x[15] -= x[ 8] 
    x[ 6] -= x[11]; x[11] -= x[ 6] 
    x[ 4] -= x[ 9]; x[ 9] -= x[ 4] 
    x[ 2] -= x[ 5]; x[ 5] -= x[ 2] 
    x[ 0] -= x[13]; x[13] -= x[ 0]

    x[14] -= x[ 9]; x[ 9] -= x[14] 
    x[12] -= x[11]; x[11] -= x[12] 
    x[10] -= x[13]; x[13] -= x[10] 
    x[ 8] -= x[ 5]; x[ 5] -= x[ 8] 
    x[ 6] -= x[ 1]; x[ 1] -= x[ 6] 
    x[ 4] -= x[ 7]; x[ 7] -= x[ 4] 
    x[ 2] -= x[15]; x[15] -= x[ 2] 
    x[ 0] -= x[ 3]; x[ 3] -= x[ 0]

    x[14] -= x[13]; x[13] -= x[14] 
    x[12] -= x[15]; x[15] -= x[12] 
    x[10] -= x[ 9]; x[ 9] -= x[10] 
    x[ 8] -= x[11]; x[11] -= x[ 8]   
    x[ 6] -= x[ 5]; x[ 5] -= x[ 6] 
    x[ 4] -= x[ 3]; x[ 3] -= x[ 4] 
    x[ 2] -= x[ 1]; x[ 1] -= x[ 2] 
    x[ 0] -= x[ 7]; x[ 7] -= x[ 0]

    x[14] -= x[15]; x[15] -= x[14] 
    x[12] -= x[13]; x[13] -= x[12] 
    x[10] -= x[11]; x[11] -= x[10] 
    x[ 8] -= x[ 9]; x[ 9] -= x[ 8] 
    x[ 6] -= x[ 7]; x[ 7] -= x[ 6] 
    x[ 4] -= x[ 5]; x[ 5] -= x[ 4] 
    x[ 2] -= x[ 3]; x[ 3] -= x[ 2] 
    x[ 0] -= x[ 1]; x[ 1] -= x[ 0] 
    
    x[ 0] = logf[int(x[ 0]) - int(kp[16]) + 256] ^ kp[ 0] 
    x[ 1] = expf[int(x[ 1]) ^ int(kp[17])] - kp[ 1] 
    x[ 2] = expf[int(x[ 2]) ^ int(kp[18])] - kp[ 2] 
    x[ 3] = logf[int(x[ 3]) - int(kp[19]) + 256] ^ kp[ 3] 
 
    x[ 4] = logf[int(x[ 4]) - int(kp[20]) + 256] ^ kp[ 4] 
    x[ 5] = expf[int(x[ 5]) ^ int(kp[21])] - kp[ 5] 
    x[ 6] = expf[int(x[ 6]) ^ int(kp[22])] - kp[ 6] 
    x[ 7] = logf[int(x[ 7]) - int(kp[23]) + 256] ^ kp[ 7] 
 
    x[ 8] = logf[int(x[ 8]) - int(kp[24]) + 256] ^ kp[ 8] 
    x[ 9] = expf[int(x[ 9]) ^ int(kp[25])] - kp[ 9] 
    x[10] = expf[int(x[10]) ^ int(kp[26])] - kp[10] 
    x[11] = logf[int(x[11]) - int(kp[27]) + 256] ^ kp[11] 
 
    x[12] = logf[int(x[12]) - int(kp[28]) + 256] ^ kp[12] 
    x[13] = expf[int(x[13]) ^ int(kp[29])] - kp[13] 
    x[14] = expf[int(x[14]) ^ int(kp[30])] - kp[14] 
    x[15] = logf[int(x[15]) - int(kp[31]) + 256] ^ kp[15] 
}
