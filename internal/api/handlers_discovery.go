package api

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/dvorinka/parcelot/internal/agentsurface"
	"github.com/dvorinka/parcelot/internal/buildinfo"
)

// llmsText serves the generated LLM-friendly documentation index.
func (s *Server) llmsText(c *gin.Context) {
	c.Header("Content-Type", "text/plain; charset=utf-8")
	c.String(http.StatusOK, agentsurface.LLMSText)
}

// agentsDiscovery serves the public machine-readable agent discovery document.
func (s *Server) agentsDiscovery(c *gin.Context) {
	doc := agentsurface.AgentsDiscovery()
	info := buildinfo.Current()
	doc["version"] = info.Version
	if s.Cfg != nil && s.Cfg.PublicBaseURL != "" {
		doc["base_url"] = s.Cfg.PublicBaseURL
	}
	c.Header("Cache-Control", "public, max-age=300")
	c.JSON(http.StatusOK, doc)
}
