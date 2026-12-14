package main

import (
	"log"
	"net/http"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type Ticket struct {
	ID      uint
	OwnerID uint
}

var db *gorm.DB

func currentUserID(c *gin.Context) uint { return c.GetUint("uid") }

func getTicket(c *gin.Context) {
	var t Ticket
	db.Where("id = ? AND owner_id = ?", c.Param("id"), currentUserID(c)).First(&t)
	c.JSON(http.StatusOK, t)
}

func closeTicket(c *gin.Context) {
	var t Ticket
	db.Where("id = ? AND owner_id = ?", c.Param("id"), currentUserID(c)).First(&t)
	log.Printf("user %d closes a ticket", currentUserID(c))
	db.Model(&t).Update("closed", true)
	c.Status(http.StatusNoContent)
}

func main() {
	r := gin.Default()
	r.GET("/tickets/:id", getTicket)
	r.POST("/tickets/:id/close", closeTicket)
	r.Run()
}
