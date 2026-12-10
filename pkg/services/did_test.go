package services_test

import (
	"context"
	"testing"

	"github.com/iden3/driver-did-iden3/pkg/document"
	"github.com/iden3/driver-did-iden3/pkg/services"
	"github.com/iden3/driver-did-iden3/pkg/services/pkh"
	"github.com/iden3/go-iden3-core/v2/w3c"
	"github.com/stretchr/testify/require"
)

const (
	invalidDID         = "https://www.w3.org/ns/did#INVALID_DID"
	methodNotSupported = "https://www.w3.org/ns/did#METHOD_NOT_SUPPORTED"
)

type chainResolver struct{ calls int }

func (r *chainResolver) Resolve(context.Context, w3c.DID, *services.ResolverOpts) (services.IdentityState, error) {
	r.calls++
	return services.IdentityState{}, nil
}

func (r *chainResolver) ResolveGist(context.Context, *services.ResolverOpts) (*services.GistInfo, error) {
	return nil, nil
}

func (r *chainResolver) BlockchainID() string { return "80002:0x0" }

type additionalResolver struct{ calls int }

func (r *additionalResolver) ResolveAndMerge(
	_ context.Context, _ w3c.DID, original *document.DidResolution,
) (*document.DidResolution, error) {
	r.calls++
	return original, nil
}

type spyPKHResolver struct {
	pkh.Resolver
	calls int
}

func (r *spyPKHResolver) Resolve(ctx context.Context, did w3c.DID) (*document.DidResolution, error) {
	r.calls++
	return r.Resolver.Resolve(ctx, did)
}

func TestGetDidDocument_SupportedDIDs(t *testing.T) {
	const (
		iden3DID = "did:iden3:polygon:amoy:xAtJWsY8SvGXds5BpaiRKnsTisb8ER2ep4ZnE9zQd"
		pkhDID   = "did:pkh:eip155:1:0x5b18eF56aA61eeAE0E3434e3c3d8AEB19b141fe7"
	)
	tests := []struct {
		name       string
		did        string
		wantErr    string
		wantChain  int
		wantPKH    int
		wantSource int
	}{
		{name: "iden3", did: iden3DID, wantChain: 1, wantSource: 1},
		{name: "pkh", did: pkhDID, wantPKH: 1, wantSource: 1},

		{name: "web, metadata service", did: "did:web:169.254.169.254", wantErr: methodNotSupported},
		{name: "web, localhost", did: "did:web:localhost", wantErr: methodNotSupported},
		{name: "web, domain with path", did: "did:web:example.com:user:alice", wantErr: methodNotSupported},
		{name: "key", did: "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK", wantErr: methodNotSupported},
		{name: "polygonid", did: "did:polygonid:polygon:amoy:2qV9QXdhXXmN5sKjN1YueMjxgRbnJcEGK2kGpvk3cq", wantErr: methodNotSupported},
		{name: "empty", did: "", wantErr: invalidDID},
		{name: "not a did", did: "example.com", wantErr: invalidDID},
		{name: "method in upper case", did: "did:WEB:example.com", wantErr: invalidDID},

		{name: "iden3, wrong id", did: "did:iden3:polygon:amoy:localhost", wantErr: invalidDID},
		{name: "iden3, wrong checksum", did: iden3DID[:len(iden3DID)-1] + "e", wantErr: invalidDID},
		{name: "iden3, other network", did: "did:iden3:polygon:main:xAtJWsY8SvGXds5BpaiRKnsTisb8ER2ep4ZnE9zQd", wantErr: invalidDID},
		{name: "iden3, path", did: iden3DID + "/../../admin", wantErr: invalidDID},
		{name: "iden3, query", did: iden3DID + "?a=b", wantErr: invalidDID},
		{name: "iden3, fragment", did: iden3DID + "#key", wantErr: invalidDID},
		{name: "iden3, empty query", did: iden3DID + "?", wantErr: invalidDID},

		{name: "pkh, wrong address", did: "did:pkh:eip155:1:localhost", wantErr: invalidDID, wantPKH: 1},
		{name: "pkh, path", did: pkhDID + "/../../admin", wantErr: invalidDID},
		{name: "pkh, query", did: pkhDID + "?a=b", wantErr: invalidDID},
		{name: "pkh, param", did: pkhDID + ";a=b", wantErr: invalidDID},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			chain, source, pkhResolver := &chainResolver{}, &additionalResolver{}, &spyPKHResolver{}
			registry := services.NewChainResolvers()
			registry.Add("polygon:amoy", chain)

			svc := services.NewDidDocumentServices(registry, nil, nil,
				services.WithThirdPartyDIDResolvers(services.ThirdPartyDidResolvers{"did:pkh": pkhResolver}),
				services.WithAdditionalSourceResolver(source),
			)

			resolution, err := svc.GetDidDocument(context.Background(), tt.did, nil)
			require.NoError(t, err)

			if tt.wantErr == "" {
				require.Nil(t, resolution.DidResolutionMetadata.Error)
				require.Equal(t, tt.did, resolution.DidDocument.ID)
			} else {
				require.NotNil(t, resolution.DidResolutionMetadata.Error)
				require.Equal(t, tt.wantErr, resolution.DidResolutionMetadata.Error.Type)
				require.Nil(t, resolution.DidDocument)
			}
			// rejected DIDs must not reach any resolver that does network calls.
			require.Equal(t, tt.wantChain, chain.calls)
			require.Equal(t, tt.wantPKH, pkhResolver.calls)
			require.Equal(t, tt.wantSource, source.calls)
		})
	}
}
