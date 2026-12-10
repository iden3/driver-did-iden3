package pkh

import (
	"fmt"
	"regexp"

	core "github.com/iden3/go-iden3-core/v2"
	"github.com/iden3/go-iden3-core/v2/w3c"
)

// accountFormat describes the CAIP-2 chain reference and
// CAIP-10 account address formats of a namespace.
type accountFormat struct {
	reference *regexp.Regexp
	address   *regexp.Regexp
}

const base58Chars = `[1-9A-HJ-NP-Za-km-z]`

var accountFormats = map[string]accountFormat{
	// https://namespaces.chainagnostic.org/eip155/caip10
	NamespaceEIP155: {
		reference: regexp.MustCompile(`^[1-9][0-9]{0,31}$`),
		address:   regexp.MustCompile(`^0x[0-9a-fA-F]{40}$`),
	},
	// https://namespaces.chainagnostic.org/bip122/caip10
	NamespaceBIP122: {
		reference: regexp.MustCompile(`^[0-9a-f]{32}$`),
		address:   regexp.MustCompile(`^[0-9a-zA-Z]{25,90}$`),
	},
	// https://namespaces.chainagnostic.org/solana/caip10
	NamespaceSolana: {
		reference: regexp.MustCompile(`^` + base58Chars + `{32}$`),
		address:   regexp.MustCompile(`^` + base58Chars + `{32,44}$`),
	},
	// https://namespaces.chainagnostic.org/tezos/caip10
	NamespaceTezos: {
		reference: regexp.MustCompile(`^Net` + base58Chars + `{12}$`),
		address:   regexp.MustCompile(`^(tz[1-4]|KT1)` + base58Chars + `{33}$`),
	},
}

// validate checks that did is did:pkh:<namespace>:<reference>:<address>.
// Returned errors wrap core.ErrIncorrectDID.
func validate(did w3c.DID) error {
	if did.Method != method {
		return fmt.Errorf("%w: expected did:%s", core.ErrIncorrectDID, method)
	}
	if len(did.IDStrings) != 3 {
		return fmt.Errorf("%w: expected did:pkh:<namespace>:<reference>:<address>", core.ErrIncorrectDID)
	}

	namespace, reference, address := did.IDStrings[0], did.IDStrings[1], did.IDStrings[2]
	format, ok := accountFormats[namespace]
	if !ok {
		return fmt.Errorf("%w: chain namespace '%s' is not supported", core.ErrIncorrectDID, namespace)
	}
	if !format.reference.MatchString(reference) {
		return fmt.Errorf("%w: invalid %s chain reference", core.ErrIncorrectDID, namespace)
	}
	if !format.address.MatchString(address) {
		return fmt.Errorf("%w: invalid %s account address", core.ErrIncorrectDID, namespace)
	}
	return nil
}
