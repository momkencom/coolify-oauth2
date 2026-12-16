package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/momkencom/coolify-oauth2/internal/config"
	"github.com/momkencom/coolify-oauth2/internal/coolify"
	"github.com/momkencom/coolify-oauth2/internal/credentials"
	"github.com/momkencom/coolify-oauth2/internal/httpserver"
	"github.com/momkencom/coolify-oauth2/internal/oauth"
	"github.com/momkencom/coolify-oauth2/internal/mcpproxy"
	"github.com/momkencom/coolify-oauth2/internal/store"
	"github.com/momkencom/coolify-oauth2/internal/session"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		log.Printf("configuration error: %v", err)
		os.Exit(1)
	}

	db, err := store.OpenSQLite(cfg.DatabasePath)
	if err != nil {
		log.Printf("credential store initialization failed: %v", err)
		os.Exit(1)
	}
	defer func() {
		if err := db.Close(); err != nil {
			log.Printf("credential store close failed: %v", err)
		}
	}()

	credentialService, err := credentials.New(db, cfg.EncryptionKey, coolify.NewValidator())
	if err != nil {
		log.Printf("credential service initialization failed: %v", err)
		os.Exit(1)
	}
	sessionManager, err := session.New(db, 12*time.Hour)
	if err != nil {
		log.Printf("session manager initialization failed: %v", err)
		os.Exit(1)
	}
	cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 5*time.Second)
	if err := sessionManager.Cleanup(cleanupCtx); err != nil {
		cleanupCancel()
		log.Printf("expired session cleanup failed: %v", err)
		os.Exit(1)
	}
	cleanupCancel()
	oauthRegistry, err := oauth.NewRegistry(db)
	if err != nil {
		log.Printf("OAuth registry initialization failed: %v", err)
		os.Exit(1)
	}
	cleanupCtx, cleanupCancel = context.WithTimeout(context.Background(), 5*time.Second)
	if err := oauthRegistry.Cleanup(cleanupCtx); err != nil {
		cleanupCancel()
		log.Printf("expired OAuth state cleanup failed: %v", err)
		os.Exit(1)
	}
	cleanupCancel()
	mcpProxy, err := mcpproxy.New(oauthRegistry, credentialService)
	if err != nil {
		log.Printf("MCP proxy initialization failed: %v", err)
		os.Exit(1)
	}
	cleanupCtx, cleanupCancel = context.WithTimeout(context.Background(), 5*time.Second)
	if err := db.DeleteExpiredAccessTokens(cleanupCtx, time.Now().UTC()); err != nil {
		cleanupCancel()
		log.Printf("expired OAuth access-token cleanup failed: %v", err)
		os.Exit(1)
	}
	cleanupCancel()
	server := httpserver.New(cfg, httpserver.Dependencies{
		Store: db, Credentials: credentialService, Sessions: sessionManager, OAuth: oauthRegistry, MCPProxy: mcpProxy,
	})

	stopped := make(chan os.Signal, 1)
	signal.Notify(stopped, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(stopped)
	go func() {
		if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("HTTP server failed: %v", err)
			os.Exit(1)
		}
	}()
	<-stopped
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := server.Shutdown(ctx); err != nil {
		log.Printf("graceful shutdown failed: %v", err)
	}
}
