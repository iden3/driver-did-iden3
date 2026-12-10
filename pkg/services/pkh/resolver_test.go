package pkh

import (
	"context"
	"testing"

	core "github.com/iden3/go-iden3-core/v2"
	"github.com/iden3/go-iden3-core/v2/w3c"
	"github.com/stretchr/testify/require"
)

func TestResolve_Valid(t *testing.T) {
	dids := []string{
		"did:pkh:eip155:1:0x5b18eF56aA61eeAE0E3434e3c3d8AEB19b141fe7",
		"did:pkh:eip155:80002:0x5b18ef56aa61eeae0e3434e3c3d8aeb19b141fe7",
		"did:pkh:bip122:000000000019d6689c085ae165831e93:128Lkh3S7CkDTBZ8W7BbpsN3YYizJMp8p6",
		"did:pkh:bip122:000000000019d6689c085ae165831e93:bc1qwz2lhc40s8ty3l5jg3plpve3y3l82x9l42q7fk",
		"did:pkh:solana:4sGjMW1sUnHzSxGspuhpqLDx6wiyjNtZ:CKg5d12Jhpej1JqtmxLJgaFqqeYjxgPqToJ4LBdvG9Ev",
		"did:pkh:tezos:NetXdQprcVkpaWU:tz1TzrmTBSuiVHV2VfMnGRMYvTEPCP42oSM8",
	}
	for _, d := range dids {
		t.Run(d, func(t *testing.T) {
			did, err := w3c.ParseDID(d)
			require.NoError(t, err)

			resolution, err := (&Resolver{}).Resolve(context.Background(), *did)
			require.NoError(t, err)
			require.Equal(t, d, resolution.DidDocument.ID)
		})
	}
}

func TestResolve_Invalid(t *testing.T) {
	dids := map[string]string{
		"too few parts":              "did:pkh:eip155:1",
		"too few parts, solana":      "did:pkh:solana:abc", // used to panic
		"too many parts":             "did:pkh:eip155:1:0x5b18eF56aA61eeAE0E3434e3c3d8AEB19b141fe7:1",
		"unknown namespace":          "did:pkh:cosmos:cosmoshub-3:cosmos1t2uflqwqe0fsj0shcfkrvpukewcw40yjj6hdc0",
		"other method":               "did:web:eip155:1:0x5b18eF56aA61eeAE0E3434e3c3d8AEB19b141fe7",
		"eip155 chain is not number": "did:pkh:eip155:main:0x5b18eF56aA61eeAE0E3434e3c3d8AEB19b141fe7",
		"eip155 domain as address":   "did:pkh:eip155:1:evil.example.com",
		"eip155 ip as address":       "did:pkh:eip155:1:169.254.169.254",
		"eip155 short address":       "did:pkh:eip155:1:0x5b18eF56aA61eeAE0E3434e3c3d8AEB19b141fe",
		"eip155 address without 0x":  "did:pkh:eip155:1:5b18eF56aA61eeAE0E3434e3c3d8AEB19b141fe7",
		"bip122 wrong chain":         "did:pkh:bip122:main:128Lkh3S7CkDTBZ8W7BbpsN3YYizJMp8p6",
		"bip122 domain as address":   "did:pkh:bip122:000000000019d6689c085ae165831e93:some-long-host-name.evil.example.com",
		"solana wrong chain":         "did:pkh:solana:main:CKg5d12Jhpej1JqtmxLJgaFqqeYjxgPqToJ4LBdvG9Ev",
		"solana address not base58":  "did:pkh:solana:4sGjMW1sUnHzSxGspuhpqLDx6wiyjNtZ:OKg5d12Jhpej1JqtmxLJgaFqqeYjxgPqToJ4LBdvG9Ev",
		"tezos wrong chain":          "did:pkh:tezos:main:tz1TzrmTBSuiVHV2VfMnGRMYvTEPCP42oSM8",
		"tezos wrong address prefix": "did:pkh:tezos:NetXdQprcVkpaWU:tz9TzrmTBSuiVHV2VfMnGRMYvTEPCP42oSM8",
	}
	for name, d := range dids {
		t.Run(name, func(t *testing.T) {
			did, err := w3c.ParseDID(d)
			require.NoError(t, err)

			resolution, err := (&Resolver{}).Resolve(context.Background(), *did)
			require.ErrorIs(t, err, core.ErrIncorrectDID)
			require.Nil(t, resolution)
		})
	}
}
