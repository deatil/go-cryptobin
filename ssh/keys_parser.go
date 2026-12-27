package ssh

import (
    "fmt"
    "bytes"
    "errors"
    "encoding/binary"
    "encoding/base64"

    "golang.org/x/crypto/ssh"
)

func ParseSSHPublicKey(in []byte) (out ssh.PublicKey, err error) {
    algo, in, ok := parseString(in)
    if !ok {
        return nil, errors.New("ssh: short read")
    }

    var rest []byte
    out, rest, err = parseSSHPubKey(in, string(algo))
    if len(rest) > 0 {
        return nil, errors.New("ssh: trailing junk in public key")
    }

    return out, err
}

func parseSSHPubKey(in []byte, algo string) (pubKey ssh.PublicKey, rest []byte, err error) {
    fn := GetPubKeyParser(algo)
    if fn != nil {
        return fn(in)
    }

    return nil, nil, fmt.Errorf("ssh: unknown key algorithm: %v", algo)
}

func parseString(in []byte) (out, rest []byte, ok bool) {
    if len(in) < 4 {
        return
    }

    length := binary.BigEndian.Uint32(in)
    in = in[4:]
    if uint32(len(in)) < length {
        return
    }

    out = in[:length]
    rest = in[length:]
    ok = true

    return
}

func parseSSHAuthorizedKey(in []byte) (out ssh.PublicKey, comment string, err error) {
    in = bytes.TrimSpace(in)

    i := bytes.IndexAny(in, " \t")
    if i == -1 {
        i = len(in)
    }

    base64Key := in[:i]

    key := make([]byte, base64.StdEncoding.DecodedLen(len(base64Key)))
    n, err := base64.StdEncoding.Decode(key, base64Key)
    if err != nil {
        return nil, "", err
    }

    key = key[:n]
    out, err = ParseSSHPublicKey(key)
    if err != nil {
        return nil, "", err
    }

    comment = string(bytes.TrimSpace(in[i:]))
    return out, comment, nil
}

func ParseSSHAuthorizedKey(in []byte) (out ssh.PublicKey, comment string, options []string, rest []byte, err error) {
    for len(in) > 0 {
        end := bytes.IndexByte(in, '\n')
        if end != -1 {
            rest = in[end+1:]
            in = in[:end]
        } else {
            rest = nil
        }

        end = bytes.IndexByte(in, '\r')
        if end != -1 {
            in = in[:end]
        }

        in = bytes.TrimSpace(in)
        if len(in) == 0 || in[0] == '#' {
            in = rest
            continue
        }

        i := bytes.IndexAny(in, " \t")
        if i == -1 {
            in = rest
            continue
        }

        if out, comment, err = parseSSHAuthorizedKey(in[i:]); err == nil {
            return out, comment, options, rest, nil
        }

        // No key type recognised. Maybe there's an options field at
        // the beginning.
        var b byte
        inQuote := false
        var candidateOptions []string
        optionStart := 0
        for i, b = range in {
            isEnd := !inQuote && (b == ' ' || b == '\t')
            if (b == ',' && !inQuote) || isEnd {
                if i-optionStart > 0 {
                    candidateOptions = append(candidateOptions, string(in[optionStart:i]))
                }
                optionStart = i + 1
            }
            if isEnd {
                break
            }
            if b == '"' && (i == 0 || (i > 0 && in[i-1] != '\\')) {
                inQuote = !inQuote
            }
        }
        for i < len(in) && (in[i] == ' ' || in[i] == '\t') {
            i++
        }
        if i == len(in) {
            // Invalid line: unmatched quote
            in = rest
            continue
        }

        in = in[i:]
        i = bytes.IndexAny(in, " \t")
        if i == -1 {
            in = rest
            continue
        }

        if out, comment, err = parseSSHAuthorizedKey(in[i:]); err == nil {
            options = candidateOptions
            return out, comment, options, rest, nil
        }

        in = rest
        continue
    }

    return nil, "", nil, nil, errors.New("ssh: no key found")
}
