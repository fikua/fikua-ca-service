package register

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"
)

var attributeNames = map[string]string{
	"2.5.4.3": "CN", "2.5.4.4": "SN", "2.5.4.5": "serialNumber", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST",
	"2.5.4.10": "O", "2.5.4.11": "OU", "2.5.4.42": "GN", "2.5.4.97": "organizationIdentifier",
}

// Name writes a distinguished name as RFC 2253 and OpenSSL do, with the names
// that crypto/x509 does not know (givenName, surname, organizationIdentifier).
func Name(der []byte) (string, error) {
	var sequence pkix.RDNSequence
	if rest, err := asn1.Unmarshal(der, &sequence); err != nil || len(rest) > 0 {
		return "", fmt.Errorf("the distinguished name cannot be read")
	}
	names := make([]string, 0, len(sequence))
	for i := len(sequence) - 1; i >= 0; i-- {
		attributes := make([]string, 0, len(sequence[i]))
		for _, a := range sequence[i] {
			name, ok := attributeNames[a.Type.String()]
			if !ok {
				name = a.Type.String()
			}
			attributes = append(attributes, name+"="+escape(fmt.Sprint(a.Value)))
		}
		names = append(names, strings.Join(attributes, "+"))
	}
	return strings.Join(names, ","), nil
}

func escape(value string) string {
	var b strings.Builder
	for i, r := range value {
		first, last := i == 0, i == len(value)-1
		if strings.ContainsRune(`,+"\<>;`, r) || (first && (r == '#' || r == ' ')) || (last && r == ' ') {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// Serial writes a serial number as OpenSSL does: hexadecimal, whole bytes.
func Serial(n *big.Int) string { return strings.ToUpper(hex.EncodeToString(n.Bytes())) }
