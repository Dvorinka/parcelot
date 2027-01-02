package api

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/dvorinka/parcelot/internal/intel"
)

func (s *Server) evaluateSSVC(c *gin.Context) {
	var in intel.SSVCInput
	if err := c.ShouldBindJSON(&in); err != nil {
		fail(c, http.StatusBadRequest, "invalid_body", "invalid SSVC evaluation payload")
		return
	}
	c.JSON(http.StatusOK, intel.EvaluateSSVC(in))
}
