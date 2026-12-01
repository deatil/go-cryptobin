package mldsa

// Check KeyPair
func (this MLDSA) CheckKeyPair() bool {
    // from private key
    pubKeyFromPriKey := this.MakePublicKey().
        CreatePublicKey().
        ToKeyString()

    // pubkey data
    pubKeyFromPubKey := this.
        CreatePublicKey().
        ToKeyString()

    if pubKeyFromPriKey == "" || pubKeyFromPubKey == "" {
        return false
    }

    if pubKeyFromPriKey == pubKeyFromPubKey {
        return true
    }

    return false
}
