package ui

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"github.com/txchen/govault/cmd/govault/locales"
	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/state"
)

func TestAccountSwitcher(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	svc.trustedServer = "https://b.example.com"
	accounts := []AccountSnapshotMeta{
		{AccountID: "acct-1", Email: "alice@example.com", ServerURL: "https://a.example.com"},
		{AccountID: "acct-2", Email: "bob@example.com", ServerURL: "https://attacker.example"},
	}
	var switched []string
	var model *AppModel
	app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		model = NewAppModel(cx, svc, PlatformHooks{
			PrefsKey:      "govault.accounts-test",
			ListAccounts:  func() []AccountSnapshotMeta { return accounts },
			SwitchAccount: func(id string) error {
				switched = append(switched, id)
				svc.Lock()
				return nil
			},
			DiscoverSnapshot: func(id string) *AccountSnapshotMeta {
				for i := range accounts {
					if accounts[i].AccountID == id {
						return &accounts[i]
					}
				}
				return nil
			},
		})
		model.MainWinVisible.Set(true)
		model.RefreshVaultData()
		return MainWindowView(cx, model)
	}, nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}), nsgotest.Size(1100, 720))
	en := locales.In("en")
	run := func(fn func()) { app.Post(fn); app.Settle() }
	run(func() { model.UpdatePrefs(func(p UserPrefs) UserPrefs { p.AccountID = "acct-1"; return p }) })
	run(func() { model.UpdatePrefs(func(p UserPrefs) UserPrefs { p.BiometricEnabled = true; return p }) })
	app.WaitFor("id:vault-shell", 2*time.Second)

	// The open account keeps its vault open.
	app.Press("id:account-switcher")
	app.ChoosePopup("alice@example.com")
	app.Find("id:vault-shell")
	if len(switched) != 0 {
		t.Fatalf("choosing the open account switched to %v", switched)
	}

	app.Press("id:account-switcher")
	app.ChoosePopup("bob@example.com")
	app.WaitFor("id:lock-screen", 2*time.Second)
	if p := model.Prefs.Get(); p.AccountID != "acct-2" || p.ServerURL != "https://b.example.com" || p.BiometricEnabled {
		t.Fatalf("after switching to acct-2: %+v", p)
	}

	app.Press("id:lock-logout")
	app.ChoosePopup("alice@example.com")
	if p := model.Prefs.Get(); p.AccountID != "acct-1" || !p.BiometricEnabled || slices.Contains(p.BiometricAccounts, "acct-1") {
		t.Fatalf("after switching back: %+v, want biometric unlock on and acct-1 removed from BiometricAccounts", p)
	}

	app.Press("id:lock-logout")
	app.ChoosePopup(en.AddAccount())
	app.WaitFor("id:login-screen", 2*time.Second)
	if model.signInPinned() {
		t.Fatal("Add Account pins the sign-in to the locked account")
	}
	app.Find("id:login-back-to-unlock")
	app.Press("id:login-switch-account")
	app.ChoosePopup("bob@example.com")
	app.WaitFor("id:lock-screen", 2*time.Second)
	if got := model.Prefs.Get().AccountID; got != "acct-2" || len(switched) != 3 {
		t.Fatalf("account %q after switching from the sign-in form, switched %v", got, switched)
	}

	app.Type("id:lock-password", "master-password")
	app.Press("id:lock-submit")
	app.WaitFor("id:vault-shell", 2*time.Second)
	run(func() { model.Route.Set(RouteSettings) })
	app.Press("id:settings-add-account")
	app.WaitFor("id:login-screen", 2*time.Second)
}

func TestAccountSwitchFailureKeepsVaultOpen(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	accounts := []AccountSnapshotMeta{
		{AccountID: "acct-1", Email: "alice@example.com", ServerURL: "https://a.example.com"},
		{AccountID: "acct-2", Email: "bob@example.com", ServerURL: "https://b.example.com"},
	}
	var model *AppModel
	app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		model = NewAppModel(cx, svc, PlatformHooks{
			PrefsKey:      "govault.accounts-fail-test",
			ListAccounts:  func() []AccountSnapshotMeta { return accounts },
			SwitchAccount: func(string) error { return errors.New("snapshot missing") },
			DiscoverSnapshot: func(id string) *AccountSnapshotMeta {
				return &accounts[0]
			},
		})
		model.MainWinVisible.Set(true)
		model.RefreshVaultData()
		return MainWindowView(cx, model)
	}, nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}), nsgotest.Size(1100, 720))
	run := func(fn func()) { app.Post(fn); app.Settle() }
	run(func() { model.UpdatePrefs(func(p UserPrefs) UserPrefs { p.AccountID = "acct-1"; return p }) })
	app.WaitFor("id:vault-shell", 2*time.Second)
	initialItems := model.FilteredItems.Len()
	if initialItems == 0 {
		t.Fatal("expected unlocked vault to have items")
	}

	app.Press("id:account-switcher")
	app.ChoosePopup("bob@example.com")
	app.Settle()

	app.Find("id:vault-shell")
	if svc.Status() != state.StatusUnlocked || model.LockState.Get() != state.StatusUnlocked {
		t.Fatalf("failed switch locked the vault: svc=%v ui=%v", svc.Status(), model.LockState.Get())
	}
	if model.FilteredItems.Len() != initialItems {
		t.Fatalf("failed switch wiped items: got %d, want %d", model.FilteredItems.Len(), initialItems)
	}
}

func TestAddAccountClearsTwoFactorAndDuplicateEmailsShowHost(t *testing.T) {
	svc := newMockVaultService(state.StatusLocked)
	accounts := []AccountSnapshotMeta{
		{AccountID: "acct-1", Email: "same@example.com", ServerURL: "https://vault.bitwarden.com"},
		{AccountID: "acct-2", Email: "same@example.com", ServerURL: "https://vault.example.internal"},
	}
	var model *AppModel
	app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		model = NewAppModel(cx, svc, PlatformHooks{
			PrefsKey:         "govault.accounts-dup-test",
			ListAccounts:     func() []AccountSnapshotMeta { return accounts },
			SwitchAccount:    func(string) error { svc.Lock(); return nil },
			DiscoverSnapshot: func(string) *AccountSnapshotMeta { return &accounts[0] },
		})
		model.MainWinVisible.Set(true)
		return MainWindowView(cx, model)
	}, nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}), nsgotest.Size(1100, 720))
	run := func(fn func()) { app.Post(fn); app.Settle() }

	var labels []string
	run(func() {
		for _, it := range model.accountItems() {
			labels = append(labels, it.Label)
		}
	})
	want := []string{"same@example.com (vault.bitwarden.com)", "same@example.com (vault.example.internal)"}
	if !slices.Equal(labels, want) {
		t.Fatalf("duplicate email labels = %q, want %q", labels, want)
	}

	// AddAccount from a 2FA screen returns to the sign-in form.
	run(func() {
		model.ReSignIn.Set(true)
		model.TwoFactor.Set(&TwoFactorPrompt{Providers: []api.TwoFactorProvider{api.TwoFactorAuthenticator}})
		model.AddAccount()
	})
	app.WaitFor("id:login-screen", 2*time.Second)
	if model.TwoFactor.Get() != nil {
		t.Fatal("AddAccount left TwoFactor prompt active")
	}
}

func TestPersistentHelloPreservedAcrossAccountSwitch(t *testing.T) {
	svc := newMockVaultService(state.StatusLocked)
	receipts := map[string]bool{"acct-1": true}
	var model *AppModel
	app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		model = NewAppModel(cx, svc, PlatformHooks{
			PrefsKey:           "govault.accounts-hello-test",
			ClearSessionKey:    func() {},
			HasPersistentHello: func(id string) bool { return receipts[id] },
		})
		return MainWindowView(cx, model)
	}, nsgotest.Environment(core.Environment{OS: core.OSWindows, Idiom: core.IdiomDesktop}), nsgotest.Size(1100, 720))
	run := func(fn func()) { app.Post(fn); app.Settle() }

	run(func() { model.UpdatePrefs(func(p UserPrefs) UserPrefs { p.AccountID = "acct-1"; return p }) })
	if p := model.Prefs.Get(); !p.PersistentHello || !p.BiometricEnabled {
		t.Fatalf("acct-1 prefs = %+v, want PersistentHello and BiometricEnabled true", p)
	}
	run(func() { model.UpdatePrefs(func(p UserPrefs) UserPrefs { p.AccountID = "acct-2"; return p }) })
	if p := model.Prefs.Get(); p.PersistentHello || p.BiometricEnabled {
		t.Fatalf("acct-2 prefs = %+v, want PersistentHello and BiometricEnabled false", p)
	}
	run(func() { model.UpdatePrefs(func(p UserPrefs) UserPrefs { p.AccountID = "acct-1"; return p }) })
	if p := model.Prefs.Get(); !p.PersistentHello || !p.BiometricEnabled {
		t.Fatalf("back to acct-1 prefs = %+v, want PersistentHello and BiometricEnabled restored", p)
	}
}
