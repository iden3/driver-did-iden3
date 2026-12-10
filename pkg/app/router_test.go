package app

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/iden3/driver-did-iden3/pkg/services"
	"github.com/stretchr/testify/require"
)

func TestRoutes(t *testing.T) {
	handlers := Handlers{DidDocumentHandler: &DidDocumentHandler{
		DidDocumentService: services.NewDidDocumentServices(services.NewChainResolvers(), nil, nil),
	}}
	routes := handlers.Routes()

	tests := []struct {
		name string
		path string
		want int
	}{
		{name: "status", path: "/status", want: http.StatusOK},
		{name: "did:web is rejected", path: "/1.0/identifiers/did:web:169.254.169.254", want: http.StatusNotImplemented},
		{name: "dns is disabled", path: "/dns/example.com", want: http.StatusNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			routes.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tt.path, http.NoBody))
			require.Equal(t, tt.want, rec.Code)
		})
	}
}
