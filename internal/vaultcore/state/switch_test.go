package state

import (
	"context"
	"testing"

	"github.com/txchen/govault/internal/vaultcore/store"
)

func TestService_SwitchAccountKeepsEveryVault(t *testing.T) {
	env := newVaultTestEnv(t)
	fileStore := store.NewFileStore(t.TempDir())
	secrets := newMemSecretStore()
	svc, err := NewService(ServiceConfig{Store: fileStore, Secrets: secrets, DeviceID: "dev-1", HTTPClient: env.server.Client()})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	ctx := context.Background()
	if err := svc.Login(ctx, LoginRequest{ServerURL: env.server.URL, Email: env.email, MasterPassword: env.password}); err != nil {
		t.Fatalf("Login: %v", err)
	}
	first := svc.Account().ID
	snap, err := fileStore.LoadSnapshot(first)
	if err != nil {
		t.Fatalf("LoadSnapshot: %v", err)
	}
	other := *snap
	other.AccountID, other.Email = "acct-2", "bob@example.com"
	if err := fileStore.SaveSnapshot(&other); err != nil {
		t.Fatalf("SaveSnapshot: %v", err)
	}

	if err := svc.SwitchAccount("missing"); err == nil || svc.Status() != StatusUnlocked {
		t.Fatalf("SwitchAccount(missing) = %v with status %v, want an error and the vault left open", err, svc.Status())
	}
	if err := svc.SwitchAccount("acct-2"); err != nil {
		t.Fatalf("SwitchAccount: %v", err)
	}
	if svc.Status() != StatusLocked || svc.Account().Email != "bob@example.com" {
		t.Fatalf("after switch: status %v, account %+v", svc.Status(), svc.Account())
	}
	if got := svc.Search("", SearchFilter{}); len(got) != 0 {
		t.Fatalf("search after switch = %d items, want none", len(got))
	}
	if _, err := fileStore.LoadSnapshot(first); err != nil {
		t.Fatalf("first account's snapshot is gone: %v", err)
	}
	if _, ok, _ := secrets.Get(refreshTokenKeyPrefix + first); !ok {
		t.Fatal("first account's refresh token is gone")
	}

	if err := svc.SwitchAccount(first); err != nil {
		t.Fatalf("SwitchAccount back: %v", err)
	}
	if err := svc.UnlockWithPassword(ctx, env.password); err != nil {
		t.Fatalf("UnlockWithPassword after switching back: %v", err)
	}
	if got := svc.Search("", SearchFilter{Category: FilterAll}); len(got) != 1 {
		t.Fatalf("search after unlocking = %d items, want 1", len(got))
	}
}
