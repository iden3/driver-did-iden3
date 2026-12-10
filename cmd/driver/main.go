package main

import (
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/ethclient"
	"github.com/iden3/driver-did-iden3/pkg/app"
	"github.com/iden3/driver-did-iden3/pkg/app/configs"
	"github.com/iden3/driver-did-iden3/pkg/document"
	"github.com/iden3/driver-did-iden3/pkg/services"
	additionalsourceresolver "github.com/iden3/driver-did-iden3/pkg/services/additional-source-resolver"
	"github.com/iden3/driver-did-iden3/pkg/services/blockchain/eth"
	"github.com/iden3/driver-did-iden3/pkg/services/ens"
	"github.com/iden3/driver-did-iden3/pkg/services/pkh"
	"github.com/iden3/driver-did-iden3/pkg/services/provers"
	core "github.com/iden3/go-iden3-core/v2"
	revocationReolver "github.com/iden3/merkletree-proof/resolvers"
)

func main() {
	cfg, err := configs.ReadConfigFromFile()
	if err != nil {
		log.Fatalf("can't read config: %+v\n", err)
	}

	var r *ens.Registry
	if cfg.Ens.EthNodeURL != "" && cfg.Ens.Network != "" {
		e, err := ethclient.Dial(cfg.Ens.EthNodeURL)
		if err != nil {
			log.Fatal("can't connect to eth network:", err)
		}
		r, err = ens.NewRegistry(e, ens.ListNetworks[cfg.Ens.Network])
		if err != nil {
			log.Fatal("can't create registry:", err)
		}
	}
	var proverRegistry *services.DIDResolutionProverRegistry
	if cfg.WalletKey != "" {
		proverRegistry, err = initDIDResolutionProverRegistry(*cfg)
		if err != nil {
			log.Fatal("can't create registry:", err)
		}
	}

	resolvers, revocationResolvers := initResolvers()
	pkhResolver, err := pkh.NewResolver()
	if err != nil {
		log.Fatalf("failed configure PKH resolver %v", err)
	}

	thirdPartyDidResolvers := services.ThirdPartyDidResolvers{}
	thirdPartyDidResolvers["did:pkh"] = pkhResolver

	var additionalSourceResolver services.AdditionalSourceResolver
	if cfg.AdditionalResolutionSource != "" {
		client := &http.Client{
			Timeout: 10 * time.Second,
		}
		additionalSourceResolver, err = additionalsourceresolver.NewAdditionalSourceResolver(cfg.AdditionalResolutionSource, client)
		if err != nil {
			log.Fatalf("failed configure additional source resolver %v", err)
		}
	}
	mux := app.Handlers{DidDocumentHandler: &app.DidDocumentHandler{
		DidDocumentService: services.NewDidDocumentServices(resolvers, r, revocationResolvers, services.WithProvers(proverRegistry), services.WithThirdPartyDIDResolvers(thirdPartyDidResolvers), services.WithAdditionalSourceResolver(additionalSourceResolver))},
	}

	server := http.Server{
		Addr:              fmt.Sprintf("%s:%d", cfg.Server.Host, cfg.Server.Port),
		Handler:           addCORSHeaders(mux.Routes()),
		ReadHeaderTimeout: time.Second,
	}
	log.Printf("HTTP server start on '%s:%d'\n", cfg.Server.Host, cfg.Server.Port)
	err = server.ListenAndServe()
	if err != nil {
		log.Fatal("not expected exit from http listener:", err)
	}
}

func initResolvers() (*services.ResolverRegistry, *revocationReolver.OnChainResolver) {
	var path string
	if len(os.Args) > 2 {
		path = os.Args[1]
	}
	rs, err := configs.ParseResolversSettings(path)
	if err != nil {
		log.Fatal("can't read resolver settings:", err)
	}
	resolvers := services.NewChainResolvers()
	var (
		ethClients             map[core.ChainID]*ethclient.Client
		stateContractAddresses map[core.ChainID]common.Address
	)
	ethClients = make(map[core.ChainID]*ethclient.Client)
	stateContractAddresses = make(map[core.ChainID]common.Address)
	for chainName, chainSettings := range rs {
		for networkName, networkSettings := range chainSettings {
			prefix := fmt.Sprintf("%s:%s", chainName, networkName)
			resolver, err := eth.NewResolver(networkSettings.NetworkURL, networkSettings.ContractAddress)
			if err != nil {
				log.Printf("failed configure resolver for network '%s', network is skipped: %v", prefix, err)
				continue
			}
			resolvers.Add(prefix, resolver)

			ethClient, err := ethclient.Dial(networkSettings.NetworkURL)
			if err != nil {
				log.Printf("failed configure revocation resolver for network '%s', network is skipped: %v", prefix, err)
				continue
			}
			chainID, err := core.GetChainID(core.Blockchain(chainName), core.NetworkID(networkName))
			if err != nil {
				log.Printf("failed configure revocation resolver for network '%s', network is skipped: %v", prefix, err)
				continue
			}
			ethClients[chainID] = ethClient
			stateContractAddresses[chainID] = common.HexToAddress(networkSettings.ContractAddress)
		}
	}
	if len(*resolvers) == 0 {
		log.Println("no networks were configured, did resolution is not available")
	}
	return resolvers, revocationReolver.NewOnChainResolver(ethClients, stateContractAddresses)
}

func initDIDResolutionProverRegistry(cfg configs.Config) (*services.DIDResolutionProverRegistry, error) {

	proverRegistry := services.NewDIDResolutionProverRegistry()

	prover, err := provers.NewEIP712Prover(cfg.WalletKey)
	if err != nil {
		return nil, err
	}
	proverRegistry.Add(document.EthereumEip712SignatureProof2021Type, prover)

	return proverRegistry, nil
}

func addCORSHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS, POST")

		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusOK)
			return
		}

		next.ServeHTTP(w, r)
	})
}
