package main

import (
	"net/http"
	"testing"
	"time"

	"github.com/dvorinka/parcelot/internal/config"
)

func TestNewHTTPServerSetsBoundedTimeouts(t *testing.T) {
	handler := http.NewServeMux()
	server := newHTTPServer("127.0.0.1:18080", handler)
	if server.Addr != "127.0.0.1:18080" || server.Handler != handler {
		t.Fatalf("server address or handler mismatch: %+v", server)
	}
	if server.ReadHeaderTimeout != 10*time.Second || server.IdleTimeout != 60*time.Second || server.MaxHeaderBytes != 1<<20 {
		t.Fatalf("unexpected server timeouts: %+v", server)
	}
}

func TestArtifactConfigSelectsObjectStore(t *testing.T) {
	local := artifactConfig(&config.Config{Env: "development", ArtifactStorage: "control-plane", ArtifactDir: "./data/artifacts"})
	if local.DefaultStorage != "control-plane" || local.LocalDir != "./data/artifacts" || local.S3 != nil {
		t.Fatalf("unexpected local artifact config: %+v", local)
	}
	remoteCfg := &config.Config{
		Env:                         "production",
		ArtifactStorage:             "object-store",
		ArtifactS3Endpoint:          "https://s3.example.com",
		ArtifactS3Bucket:            "bucket",
		ArtifactS3Region:            "eu-central-1",
		ArtifactS3PathStyle:         true,
		ArtifactS3AllowInsecureHTTP: false,
		ArtifactS3Timeout:           45 * time.Second,
	}
	remote := artifactConfig(remoteCfg)
	if remote.S3 == nil {
		t.Fatal("object-store configuration did not build S3 settings")
	}
	if remote.S3.Endpoint != remoteCfg.ArtifactS3Endpoint || remote.S3.Bucket != remoteCfg.ArtifactS3Bucket ||
		remote.S3.AllowInsecureHTTP || remote.S3.RequestTimeout != 45*time.Second {
		t.Fatalf("unexpected S3 config: %+v", remote.S3)
	}
}

func TestTracerConfigCopiesObservabilityFields(t *testing.T) {
	cfg := &config.Config{
		Env:                "production",
		OTELServiceName:    "parcelot-api",
		OTELEndpoint:       "http://collector:4318",
		OTELProtocol:       "http/protobuf",
		OTELSampleRatio:    0.25,
		OTELFlushInterval:  2 * time.Second,
		OTELHeaders:        "Authorization=Bearer%20token",
		OTELTracesEndpoint: "http://collector:4318/v1/traces",
	}
	got := tracerConfig(cfg)
	if got.ServiceName != cfg.OTELServiceName || got.Environment != cfg.Env ||
		got.OTLPEndpoint != cfg.OTELEndpoint || got.OTLPTracesEndpoint != cfg.OTELTracesEndpoint ||
		got.OTLPProtocol != cfg.OTELProtocol || got.OTLPHeaders != cfg.OTELHeaders ||
		got.SampleRatio != cfg.OTELSampleRatio || got.FlushInterval != cfg.OTELFlushInterval {
		t.Fatalf("tracer config mismatch: %+v", got)
	}
}
