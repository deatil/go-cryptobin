package ssh

import (
    "io"
    "bytes"
    "errors"
    "strings"
    "encoding/base64"

    "golang.org/x/crypto/ssh"
)

// Parse KnownHosts
func ParseKnownHosts(in []byte) (marker string, hosts []string, pubKey ssh.PublicKey, comment string, rest []byte, err error) {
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

		// Strip out the beginning of the known_host key.
		// This is either an optional marker or a (set of) hostname(s).
		keyFields := bytes.Fields(in)
		if len(keyFields) < 3 || len(keyFields) > 5 {
			return "", nil, nil, "", nil, errors.New("ssh: invalid entry in known_hosts data")
		}

		// keyFields[0] is either "@cert-authority", "@revoked" or a comma separated
		// list of hosts
		marker := ""
		if keyFields[0][0] == '@' {
			marker = string(keyFields[0][1:])
			keyFields = keyFields[1:]
		}

		hosts := string(keyFields[0])
		// keyFields[1] contains the key type (e.g. “ssh-rsa”).
		// However, that information is duplicated inside the
		// base64-encoded key and so is ignored here.

		key := bytes.Join(keyFields[2:], []byte(" "))
		if pubKey, comment, err = parseAuthorizedKey(key); err != nil {
			return "", nil, nil, "", nil, err
		}

		return marker, strings.Split(hosts, ","), pubKey, comment, rest, nil
	}

	return "", nil, nil, "", nil, io.EOF
}

func parseAuthorizedKey(in []byte) (out ssh.PublicKey, comment string, err error) {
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
	out, err = ParsePublicKey(key)
	if err != nil {
		return nil, "", err
	}
	comment = string(bytes.TrimSpace(in[i:]))
	return out, comment, nil
}

// MarshalAuthorizedKey serializes key for inclusion in an OpenSSH
// authorized_keys file. The return value ends with newline.
func MarshalAuthorizedKey(key ssh.PublicKey) []byte {
	b := &bytes.Buffer{}
	b.WriteString(key.Type())
	b.WriteByte(' ')
	e := base64.NewEncoder(base64.StdEncoding, b)
	e.Write(key.Marshal())
	e.Close()
	b.WriteByte('\n')
	return b.Bytes()
}

// Marshal AuthorizedKey With Comment
func MarshalAuthorizedKeyWithComment(key ssh.PublicKey, comment string) []byte {
    b := &bytes.Buffer{}

    // type
    b.WriteString(key.Type())
    b.WriteByte(' ')

    // key
    e := base64.NewEncoder(base64.StdEncoding, b)
    e.Write(key.Marshal())
    e.Close()

    // comment
    b.WriteByte(' ')
    b.WriteString(comment)

    b.WriteByte('\n')
    return b.Bytes()
}

func NewPublicKey(key any) (out ssh.PublicKey, err error) {
    newFunc := GetNewPublicKeyFunc(GetStructName(key))
    if newFunc != nil {
        return newFunc(key)
    }

    return ssh.NewPublicKey(key)
}

func ParseAuthorizedKey(in []byte) (out ssh.PublicKey, comment string, options []string, rest []byte, err error) {
    out, comment, options, rest, err = ssh.ParseAuthorizedKey(in)
    if err != nil {
        out, comment, options, rest, err = ParseSSHAuthorizedKey(in)
    }

    return
}

func ParsePublicKey(in []byte) (out ssh.PublicKey, err error) {
    out, err = ssh.ParsePublicKey(in)
    if err != nil {
        out, err = ParseSSHPublicKey(in)
    }

    return
}

func NewSignerFromKey(key any) (out ssh.Signer, err error) {
    newFunc := GetNewSignerFromKeyFunc(GetStructName(key))
    if newFunc != nil {
        return newFunc(key)
    }

    return ssh.NewSignerFromKey(key)
}

func ParsePrivateKey(pemBytes []byte) (ssh.Signer, error) {
    key, err := ParseRawPrivateKey(pemBytes)
    if err != nil {
        return nil, err
    }

    return NewSignerFromKey(key)
}

func ParsePrivateKeyWithPassphrase(pemBytes, passphrase []byte) (ssh.Signer, error) {
    key, err := ParseRawPrivateKeyWithPassphrase(pemBytes, passphrase)
    if err != nil {
        return nil, err
    }

    return NewSignerFromKey(key)
}

func ParseRawPrivateKey(pemBytes []byte) (out any, err error) {
    out, err = ssh.ParseRawPrivateKey(pemBytes)
    if err == nil {
        return
    }

    for _, newFunc := range parseRawPrivateKeyFuncs {
        out, err = newFunc(pemBytes)
        if err == nil {
            return
        }
    }

    return
}

func ParseRawPrivateKeyWithPassphrase(pemBytes, passphrase []byte) (out any, err error) {
    out, err = ssh.ParseRawPrivateKeyWithPassphrase(pemBytes, passphrase)
    if err == nil {
       return
    }

    for _, newFunc := range parseRawPrivateKeyWithPassphraseFuncs {
        out, err = newFunc(pemBytes, passphrase)
        if err == nil {
            return
        }
    }

    return
}
