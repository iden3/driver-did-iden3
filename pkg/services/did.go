package services

import (
	"context"
	"fmt"
	"math/big"
	"net"
	"strings"

	"github.com/iden3/driver-did-iden3/pkg/document"
	"github.com/iden3/driver-did-iden3/pkg/services/ens"
	core "github.com/iden3/go-iden3-core/v2"
	"github.com/iden3/go-iden3-core/v2/w3c"
	"github.com/iden3/go-schema-processor/v2/verifiable"
	"github.com/iden3/merkletree-proof/resolvers"
	"github.com/pkg/errors"
)

const (
	ensResolverKey = "description"
)

// supportedDIDMethods is the allowlist of DID methods that can be resolved.
// Any other method (did:web, did:key, ...) is rejected before any resolver is called.
var supportedDIDMethods = map[string]struct{}{
	string(core.DIDMethodIden3): {},
	"pkh":                       {},
}

type thirdPartyResolver interface {
	Resolve(ctx context.Context, did w3c.DID) (*document.DidResolution, error)
}

type AdditionalSourceResolver interface {
	ResolveAndMerge(ctx context.Context, did w3c.DID, originalResolution *document.DidResolution) (*document.DidResolution, error)
}

type ThirdPartyDidResolvers map[string]thirdPartyResolver

type DidDocumentServices struct {
	resolvers                *ResolverRegistry
	ens                      *ens.Registry
	provers                  *DIDResolutionProverRegistry
	revStatusOnChainResolver *resolvers.OnChainResolver
	thirdPartyResolvers      ThirdPartyDidResolvers
	additionalSourceResolver AdditionalSourceResolver
}

type ResolverOpts struct {
	State     *big.Int
	GistRoot  *big.Int
	Signature string
}

type DidDocumentOption func(*DidDocumentServices)

func WithProvers(provers *DIDResolutionProverRegistry) DidDocumentOption {
	return func(d *DidDocumentServices) {
		d.provers = provers
	}
}

func WithThirdPartyDIDResolvers(thirdPartyResolvers ThirdPartyDidResolvers) DidDocumentOption {
	return func(d *DidDocumentServices) {
		d.thirdPartyResolvers = thirdPartyResolvers
	}
}

func WithAdditionalSourceResolver(resolver AdditionalSourceResolver) DidDocumentOption {
	return func(d *DidDocumentServices) {
		d.additionalSourceResolver = resolver
	}
}

func NewDidDocumentServices(resolverRegistry *ResolverRegistry, registry *ens.Registry, revStatusOnChainResolver *resolvers.OnChainResolver, opts ...DidDocumentOption) *DidDocumentServices {
	didDocumentService := &DidDocumentServices{resolverRegistry, registry, nil, revStatusOnChainResolver, nil, nil}

	for _, opt := range opts {
		opt(didDocumentService)
	}
	return didDocumentService
}

// GetDidDocument return did document by identifier.
func (d *DidDocumentServices) GetDidDocument(ctx context.Context, did string, opts *ResolverOpts) (*document.DidResolution, error) {
	if opts == nil {
		opts = &ResolverOpts{}
	}

	userDID, err := parseSupportedDID(did)
	errResolution, err := expectedError(err)
	if errResolution != nil || err != nil {
		return errResolution, err
	}

	didParts := strings.Split(userDID.String(), ":")
	didPrefix := fmt.Sprintf("%s:%s", didParts[0], didParts[1])
	thirdPartyResolver := d.thirdPartyResolvers[didPrefix]
	if thirdPartyResolver != nil {
		resolution, resolveErr := thirdPartyResolver.Resolve(ctx, *userDID)
		errResolution, err = expectedError(resolveErr)
		if errResolution != nil || err != nil {
			return errResolution, err
		}
		return d.resolveAdditionalSource(ctx, *userDID, resolution)
	}

	userID, resolver, errResolution, err := d.getResolverForDID(*userDID)
	if errResolution != nil || err != nil {
		return errResolution, err
	}

	identityState, err := resolver.Resolve(ctx, *userDID, opts)
	errResolution, err = handleIdentityResolveError(err, opts, userID.BigInt())
	if errResolution != nil || err != nil {
		return errResolution, err
	}

	info, err := identityState.StateInfo.ToDidRepresentation()
	if err != nil {
		return nil, fmt.Errorf("invalid resolver response: %v", err)
	}

	gist, err := identityState.GistInfo.ToDidRepresentation()
	if err != nil {
		return nil, fmt.Errorf("invalid resolver response: %v", err)
	}

	didResolution := document.NewDidResolution()
	didResolution.DidDocument.ID = did

	addr, err := core.EthAddressFromID(userID)

	chainIDStateAddress := resolver.BlockchainID()

	if err == nil {
		didResolution.DidDocument.Context = append(didResolution.DidDocument.Context.([]string), document.EcdsaSecp256k1RecoveryContext)
		addressString := fmt.Sprintf("%x", addr)
		blockchainAccountID := fmt.Sprintf("eip155:%s:0x%s", strings.Split(chainIDStateAddress, ":")[0], addressString)
		didResolution.DidDocument.VerificationMethod = append(
			didResolution.DidDocument.VerificationMethod,
			verifiable.CommonVerificationMethod{
				ID:                  fmt.Sprintf("%s#ethereum-based-id", did),
				Type:                document.EcdsaSecp256k1RecoveryMethod2020Type,
				Controller:          did,
				BlockchainAccountID: blockchainAccountID,
			},
		)
	}

	isPublished := isPublished(identityState.StateInfo)
	didResolution.DidDocument.VerificationMethod = append(
		didResolution.DidDocument.VerificationMethod,
		verifiable.CommonVerificationMethod{
			ID:                   fmt.Sprintf("%s#state-info", did),
			Type:                 document.StateType,
			StateContractAddress: chainIDStateAddress,
			Controller:           did,
			IdentityState: verifiable.IdentityState{
				Published: &isPublished,
				Info:      info,
				Global:    gist,
			},
		},
	)

	if gist != nil && gist.Proof != nil {
		didResolution.DidDocument.Context = append(didResolution.DidDocument.Context.([]string), document.Iden3proofsContext)
	}

	if opts.Signature != "" {
		err = d.attachResolutionProof(didResolution, *userDID, identityState, isPublished, opts)
		if err != nil {
			return nil, err
		}
	}

	return d.resolveAdditionalSource(ctx, *userDID, didResolution)
}

// parseSupportedDID parses did and rejects everything that the driver must not resolve:
// methods out of supportedDIDMethods, and DID URLs (params, path, query or fragment).
// Method specific identifiers are validated by the resolver of the method.
func parseSupportedDID(did string) (*w3c.DID, error) {
	parsed, err := w3c.ParseDID(did)
	if err != nil {
		// wrap original error while categorizing it as ErrIncorrectDID
		return nil, fmt.Errorf("%w: %v", core.ErrIncorrectDID, err)
	}
	if _, ok := supportedDIDMethods[parsed.Method]; !ok {
		return nil, fmt.Errorf("%w: '%s'", core.ErrDIDMethodNotSupported, parsed.Method)
	}
	if parsed.IsURL() || parsed.String() != did {
		return nil, fmt.Errorf("%w: DID URL is not supported", core.ErrIncorrectDID)
	}
	return parsed, nil
}

func (d *DidDocumentServices) getResolverForDID(userDID w3c.DID) (core.ID, Resolver, *document.DidResolution, error) {
	userID, err := core.IDFromDID(userDID)
	errResolution, err := expectedError(err)
	if errResolution != nil || err != nil {
		return core.ID{}, nil, errResolution, err
	}

	b, err := core.BlockchainFromID(userID)
	errResolution, err = expectedError(err)
	if errResolution != nil || err != nil {
		return core.ID{}, nil, errResolution, err
	}

	n, err := core.NetworkIDFromID(userID)
	errResolution, err = expectedError(err)
	if errResolution != nil || err != nil {
		return core.ID{}, nil, errResolution, err
	}

	resolver, err := d.resolvers.GetResolverByNetwork(string(b), string(n))
	errResolution, err = expectedError(err)
	if errResolution != nil || err != nil {
		return core.ID{}, nil, errResolution, err
	}

	return userID, resolver, nil, nil
}

func handleIdentityResolveError(err error, opts *ResolverOpts, userID *big.Int) (*document.DidResolution, error) {
	if err == nil {
		return nil, nil
	}

	if errors.Is(err, ErrNotFound) && (opts.State != nil || opts.GistRoot != nil) {
		gen, errr := isGenesis(userID, opts.State)
		if errr != nil {
			return nil, fmt.Errorf("invalid state: %v", errr)
		}
		if !gen {
			return document.NewDidNotFoundResolution(err.Error()), nil
		}
		return nil, nil
	} else if opts.State != nil {
		return document.NewDidNotFoundResolution(err.Error()), nil
	}

	return nil, nil
}

// ResolveDNSDomain return did document by domain via DNS.
func (d *DidDocumentServices) ResolveDNSDomain(ctx context.Context, domain string) (*document.DidResolution, error) {
	domain = fmt.Sprintf("_did.%s", domain)
	records, err := net.LookupTXT(domain)
	if err != nil {
		return nil, errors.Wrapf(err, "failed lookup domain '%s'", domain)
	}

	if len(records) == 0 {
		return nil, errors.Errorf("domain '%s' doesn't contain text fields", domain)
	}

	var (
		did *w3c.DID
		v   string
	)
	// try to find correct did.
	for _, v = range records {
		did, err = w3c.ParseDID(v)
		if did != nil && err == nil {
			break
		}
	}

	if err != nil {
		return nil, err
	}

	if did == nil {
		return nil, errors.Errorf("did not found for domain '%s'", domain)
	}

	return d.GetDidDocument(ctx, v, nil)
}

// ResolveENSDomain return did document via ENS resolver.
func (d *DidDocumentServices) ResolveENSDomain(ctx context.Context, domain string) (*document.DidResolution, error) {
	res, err := d.ens.Resolver(domain)
	if err != nil {
		return nil, err
	}

	did, err := res.Text(ensResolverKey)
	if err != nil {
		return nil, err
	}

	return d.GetDidDocument(ctx, did, nil)
}

func (d *DidDocumentServices) GetGist(ctx context.Context, chain, network string, opts *ResolverOpts) (*verifiable.GistInfo, error) {
	if opts == nil {
		opts = &ResolverOpts{}
	}
	resolver, err := d.resolvers.GetResolverByNetwork(chain, network)
	if err != nil {
		return nil, err
	}

	gistInfo, err := resolver.ResolveGist(ctx, opts)
	if err != nil {
		return nil, err
	}
	return gistInfo.ToDidRepresentation()
}

// ResolveCredentialStatus return revocation status.
func (d *DidDocumentServices) ResolveCredentialStatus(ctx context.Context, issuerDid string, credentialStatus verifiable.CredentialStatus) (verifiable.RevocationStatus, error) {
	did, err := w3c.ParseDID(issuerDid)
	if err != nil {
		return verifiable.RevocationStatus{}, err
	}
	ctx = verifiable.WithIssuerDID(ctx, did)
	return d.revStatusOnChainResolver.Resolve(ctx, credentialStatus)
}

func (d *DidDocumentServices) resolveAdditionalSource(ctx context.Context, did w3c.DID, originalResolution *document.DidResolution) (*document.DidResolution, error) {
	if d.additionalSourceResolver == nil {
		return originalResolution, nil
	}
	merged, err := d.additionalSourceResolver.ResolveAndMerge(ctx, did, originalResolution)
	if err != nil {
		return originalResolution, nil
	}
	return merged, nil
}

func (d *DidDocumentServices) attachResolutionProof(didRes *document.DidResolution,
	userDID w3c.DID,
	identityState IdentityState,
	isPublished bool,
	opts *ResolverOpts) error {
	if d.provers == nil {
		return errors.New("provers are not initialized")
	}
	prover, err := d.provers.GetDIDResolutionProverByProofType(verifiable.ProofType(opts.Signature))
	if err != nil {
		return err
	}
	stateType := IdentityStateType
	if opts.GistRoot != nil {
		stateType = GlobalStateType
	}

	if stateType == IdentityStateType && ((opts.State != nil && identityState.StateInfo == nil) || !isPublished) { // this case is genesis state
		// fill state info for genesis state to be able to prove it

		state := opts.State
		if state == nil {
			state = big.NewInt(0)
		}
		identityState.StateInfo = &StateInfo{
			ID:                  userDID,
			State:               state,
			ReplacedByState:     big.NewInt(0),
			CreatedAtTimestamp:  big.NewInt(0),
			ReplacedAtTimestamp: big.NewInt(0),
			CreatedAtBlock:      big.NewInt(0),
			ReplacedAtBlock:     big.NewInt(0),
		}
	}

	didResolutionProof, err := prover.Prove(userDID, identityState, stateType)
	if err != nil {
		return err
	}

	didRes.DidResolutionMetadata.Context = document.DidResolutionMetadataSigContext()
	didRes.DidResolutionMetadata.Proof = append(didRes.DidResolutionMetadata.Proof, didResolutionProof)
	return nil
}

func isPublished(si *StateInfo) bool {
	if si == nil || si.State == nil {
		return false
	}
	return si.State.Cmp(big.NewInt(0)) != 0
}

func isGenesis(id, state *big.Int) (bool, error) {
	if state == nil {
		return false, nil
	}

	isGenesis, err := core.CheckGenesisStateID(id, state)
	if err != nil {
		return false, err
	}

	return isGenesis, nil
}

func expectedError(err error) (*document.DidResolution, error) {
	if err == nil {
		return nil, nil
	}
	switch {
	case errors.Is(err, core.ErrIncorrectDID):
		return document.NewDidInvalidResolution(err.Error()), nil
	case
		errors.Is(err, core.ErrBlockchainNotSupportedForDID),
		errors.Is(err, core.ErrNetworkNotSupportedForDID):
		return document.NewNetworkNotSupportedForDID(err.Error()), nil
	case errors.Is(err, core.ErrDIDMethodNotSupported),
		errors.Is(err, core.ErrMethodUnknown):
		return document.NewDidMethodNotSupportedResolution(err.Error()), nil
	}
	return nil, err
}

// after discussion we decided not to include state in verification method id,
// so we can have consistent id for verification
// func getRepresentaionID(did string, state IdentityState) string {
// 	if state.StateInfo != nil && state.StateInfo.State != nil {
// 		h, _ := merkletree.NewHashFromBigInt(state.StateInfo.State)
// 		return fmt.Sprintf("%s?state=%s", did, h.Hex())
// 	}
// 	return did
// }
