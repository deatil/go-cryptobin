package saferplus

// unsigned char = uint8
// unsigned short = uint16
// unsigned int = uint32

// This is a forward single layer PHT transform.
func PHT(b []byte) {
    b[1] = (b[0] + b[1])
    b[0]  = (b[0] + (b[1] & 255)) & 255

    b[3] = (b[3] + b[2])
    b[2]  = (b[2] + (b[3] & 255)) & 255  
    
    b[5] = (b[5] + b[4])
    b[4]  = (b[4] + (b[5] & 255)) & 255

    b[7] = (b[7] + b[6])
    b[6]  = (b[6] + (b[7] & 255)) & 255  
    
    b[9] = (b[9] + b[8])
    b[8]  = (b[8] + (b[9] & 255)) & 255 

    b[11] = (b[11] + b[10])
    b[10] = (b[10] + (b[11] & 255)) & 255

    b[13] = (b[13] + b[12])
    b[12] = (b[12] + (b[13] & 255)) & 255

    b[15] = (b[15] + b[14])
    b[14] = (b[14] + (b[15] & 255)) & 255
}

// This is an inverse single layer PHT transform
func iPHT(b []byte) {
    b[14] = (b[14] - b[15])
    b[15] = (b[15] - (b[14] & 255)) & 255 

    b[12] = (b[12] - b[13])
    b[13] = (b[13] - (b[12] & 255)) & 255 

    b[10] = (b[10] - b[11])
    b[11] = (b[11] - (b[10] & 255)) & 255 

    b[8] = (b[8] - b[9])
    b[9]  = (b[9] - (b[8] & 255)) & 255

    b[6] = (b[6] - b[7])
    b[7]  = (b[7] - (b[6] & 255)) & 255
    
    b[4] = (b[4] - b[5])
    b[5]  = (b[5] - (b[4] & 255)) & 255

    b[2] = (b[2] - b[3])
    b[3]  = (b[3] - (b[2] & 255)) & 255

    b[0] = (b[0] - b[1])
    b[1]  = (b[1] - (b[0] & 255)) & 255 
}

// This is the "Armenian" Shuffle.  It takes the input from b and stores it in b2 
func SHUF(b, b2 []byte) {
    b2[0] = b[8]; b2[1] = b[11]; b2[2] = b[12]; b2[3] = b[15]
    b2[4] = b[2]; b2[5] = b[1]; b2[6] = b[6]; b2[7] = b[5]
    b2[8] = b[10]; b2[9] = b[9]; b2[10] = b[14]; b2[11] = b[13]
    b2[12] = b[0]; b2[13] = b[7]; b2[14] = b[4]; b2[15] = b[3]
}

// This is the inverse shuffle.  It takes from b and gives to b2 
func iSHUF(b, b2 []byte) {
    b2[0] = b[12]; b2[1] = b[5]; b2[2] = b[4]; b2[3] = b[15]
    b2[4] = b[14]; b2[5] = b[7]; b2[6] = b[6]; b2[7] = b[13]
    b2[8] = b[0]; b2[9] = b[9]; b2[10] = b[8]; b2[11] = b[1]
    b2[12] = b[2]; b2[13] = b[11]; b2[14] = b[10]; b2[15] = b[3]
}

/* The complete forward Linear Transform layer.  
 * Note that alternating usage of b and b2.  
 * Each round of LT starts in 'b' and ends in 'b2'.  
 */
func LT(b, b2 []byte) {
    PHT(b);  SHUF(b, b2)
    PHT(b2); SHUF(b2, b)
    PHT(b);  SHUF(b, b2)
    PHT(b2)
}

func iLT(b, b2 []byte) {
    iPHT(b)
    iSHUF(b, b2); iPHT(b2)
    iSHUF(b2, b); iPHT(b)
    iSHUF(b, b2); iPHT(b2)
}

