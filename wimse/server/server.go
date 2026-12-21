package cofide_wimse_server

import (
	"context"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"time"

	pb "github.com/cofide/minispire/pkg/wimse"
	"github.com/cofide/wimse-s2s-httpsig-poc/internal/spirehelper"
	"github.com/cofide/wimse-s2s-httpsig-poc/wimse/shared"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
	"github.com/yaronf/httpsign"
)

func wimseError(w http.ResponseWriter) {
	http.Error(w, "Bad request", http.StatusBadRequest)
}

type Server struct {
	// internal HTTP server
	http *http.Server

	// consumer given http server
	upstreamHTTP *http.Server

	*spirehelper.SpireHelper
}

func NewServer(server *http.Server, opts ...ServerOption) *Server {
	s := &Server{
		upstreamHTTP: server,
		SpireHelper: &spirehelper.SpireHelper{
			Ctx:        context.Background(),
			SpireAddr:  "unix:///tmp/spire.sock",
			Authorizer: tlsconfig.AuthorizeAny(),
		},
	}

	if os.Getenv("SPIFFE_ENDPOINT_SOCKET") != "" {
		s.SpireAddr = os.Getenv("SPIFFE_ENDPOINT_SOCKET")
	}

	for _, opt := range opts {
		opt(s)
	}

	return s
}

func (s *Server) getHttp() *http.Server {
	var upstreamHandler http.Handler = http.DefaultServeMux
	if s.upstreamHTTP.Handler != nil {
		upstreamHandler = s.upstreamHTTP.Handler
	}

	var handler http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.EnsureSpire()
		s.WaitReady()

		// The WIT must be validated against the trust bundle before anything
		// in it, including the key in its cnf claim, is relied on
		wit, err := shared.VerifyWIT(r.Header.Get("workload-identity-token"), s.JWTSource)
		if err != nil {
			log.Printf("Invalid token: %v\n", err)
			wimseError(w)
			return
		}

		slog.Info("wit", "wit", r.Header.Get("workload-identity-token"), "sub", wit.Subject)

		verifier, err := httpsign.NewP256Verifier(*wit.Key, httpsign.NewVerifyConfig().SetKeyID("wimse"), httpsign.Headers("@request-target", "Workload-Identity-Token"))
		if err != nil {
			log.Printf("Unable to create verifier: %v\n", err)
			wimseError(w)
			return
		}

		err = httpsign.VerifyRequest("wimse", *verifier, r)
		if err != nil {
			log.Printf("Invalid signature: %v\n", err)
			wimseError(w)
			return
		}

		svid, err := s.GetWITSVID()
		if err != nil {
			log.Printf("Unable to get WIT SVID: %v\n", err)
			wimseError(w)
			return
		}

		capture := httptest.NewRecorder()
		upstreamHandler.ServeHTTP(capture, r)

		resp := capture.Result()
		resp.Header.Set("workload-identity-token", svid.WitSvid)

		resp.Header.Set("content-length", fmt.Sprintf("%d", capture.Body.Len()))
		if resp.Header.Get("Date") == "" {
			resp.Header.Set("Date", time.Now().UTC().Format(http.TimeFormat))
		}

		signedHeaders := []string{"@status", "date", "workload-identity-token"}
		if resp.Body != nil {
			digest, err := httpsign.GenerateContentDigestHeader(&resp.Body, []string{httpsign.DigestSha256})
			if err != nil {
				log.Printf("Unable to generate content digest: %v\n", err)
				http.Error(w, "Internal server error", http.StatusInternalServerError)
				return
			}
			resp.Header.Set("content-digest", digest)
			signedHeaders = append(signedHeaders, "content-digest")
		}

		mustSignIfPresent := []string{"content-type", "content-length", "authorization", "txn-token"}
		for _, header := range mustSignIfPresent {
			if resp.Header.Get(header) != "" {
				signedHeaders = append(signedHeaders, header)
			}
		}

		signer, err := shared.GetWITHTTPSigner(
			svid.WitSvidKey,
			signedHeaders)

		if err != nil {
			log.Printf("Unable to create signer: %v\n", err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
		sigInput, sig, err := httpsign.SignResponse("wimse", *signer, resp, r)
		if err != nil {
			log.Printf("Unable to sign response: %v\n", err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}

		for k, v := range resp.Header {
			w.Header().Set(k, v[0])
		}
		w.Header().Set("Signature", sig)
		w.Header().Set("Signature-Input", sigInput)

		w.WriteHeader(resp.StatusCode)
		_, err = io.Copy(w, resp.Body)
		if err != nil {
			log.Printf("Unable to copy body: %v\n", err)
		}
	})

	if s.http != nil {
		s.http.TLSConfig = s.upstreamHTTP.TLSConfig
		s.http.Handler = handler
		s.http.Addr = s.upstreamHTTP.Addr
		s.http.ReadTimeout = s.upstreamHTTP.ReadTimeout
		s.http.ReadHeaderTimeout = s.upstreamHTTP.ReadHeaderTimeout
		s.http.WriteTimeout = s.upstreamHTTP.WriteTimeout
		s.http.IdleTimeout = s.upstreamHTTP.IdleTimeout
		s.http.MaxHeaderBytes = s.upstreamHTTP.MaxHeaderBytes
		s.http.ConnState = s.upstreamHTTP.ConnState
		s.http.ErrorLog = s.upstreamHTTP.ErrorLog
		s.http.BaseContext = s.upstreamHTTP.BaseContext
		s.http.ConnContext = s.upstreamHTTP.ConnContext
		s.http.DisableGeneralOptionsHandler = s.upstreamHTTP.DisableGeneralOptionsHandler

		return s.http
	}

	s.http = &http.Server{
		TLSConfig:                    s.upstreamHTTP.TLSConfig,
		Handler:                      handler,
		Addr:                         s.upstreamHTTP.Addr,
		ReadTimeout:                  s.upstreamHTTP.ReadTimeout,
		ReadHeaderTimeout:            s.upstreamHTTP.ReadHeaderTimeout,
		WriteTimeout:                 s.upstreamHTTP.WriteTimeout,
		IdleTimeout:                  s.upstreamHTTP.IdleTimeout,
		MaxHeaderBytes:               s.upstreamHTTP.MaxHeaderBytes,
		ConnState:                    s.upstreamHTTP.ConnState,
		ErrorLog:                     s.upstreamHTTP.ErrorLog,
		BaseContext:                  s.upstreamHTTP.BaseContext,
		ConnContext:                  s.upstreamHTTP.ConnContext,
		DisableGeneralOptionsHandler: s.upstreamHTTP.DisableGeneralOptionsHandler,
	}

	return s.http
}

func (w *Server) Close() error {
	return w.getHttp().Close()
}
func (w *Server) ListenAndServe() error {
	w.EnsureSpire()
	w.WaitReady()

	return w.getHttp().ListenAndServe()
}
func (w *Server) ListenAndServeTLS(_, _ string) error {
	w.EnsureSpire()
	w.WaitReady()
	return w.getHttp().ListenAndServeTLS("", "") // certs and keys verridden by SPIRE
}
func (w *Server) RegisterOnShutdown(f func()) {
	w.EnsureSpire()
	w.WaitReady()
	w.getHttp().RegisterOnShutdown(f)
}
func (w *Server) Serve(l net.Listener) error {
	return w.ServeTLS(l, "", "") // certs and keys verridden by SPIRE
}
func (w *Server) ServeTLS(l net.Listener, _, _ string) error {
	w.EnsureSpire()
	w.WaitReady()
	return w.getHttp().ServeTLS(l, "", "") // certs and keys verridden by SPIRE
}
func (w *Server) SetKeepAlivesEnabled(v bool) {
	w.getHttp().SetKeepAlivesEnabled(v)
}
func (w *Server) Shutdown(ctx context.Context) error {
	return w.getHttp().Shutdown(ctx)
}

func (c *Server) GetWITSVID() (*pb.WITSVID, error) {
	return shared.GetWITSVID(c.SpireAddr)
}
