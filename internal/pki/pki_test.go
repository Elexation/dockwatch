package pki

import (
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"
	"time"
)

var testNow = time.Date(2026, 6, 7, 12, 0, 0, 0, time.UTC)

func hasExtUsage(cert *x509.Certificate, want x509.ExtKeyUsage) bool {
	for _, u := range cert.ExtKeyUsage {
		if u == want {
			return true
		}
	}
	return false
}

func approx(t *testing.T, label string, got, want time.Time) {
	t.Helper()
	if d := got.Sub(want); d < -time.Second || d > time.Second {
		t.Errorf("%s = %v, want ~%v (off by %v)", label, got, want, d)
	}
}

func TestMintCA(t *testing.T) {
	ca, err := MintCA(testNow)
	if err != nil {
		t.Fatalf("MintCA: %v", err)
	}
	c := ca.Cert
	if !c.IsCA {
		t.Error("CA cert IsCA = false")
	}
	if !c.MaxPathLenZero {
		t.Error("CA MaxPathLenZero = false, want true (may sign leaves only)")
	}
	if c.KeyUsage&x509.KeyUsageCertSign == 0 {
		t.Error("CA missing KeyUsageCertSign")
	}
	if c.PublicKeyAlgorithm != x509.ECDSA {
		t.Errorf("CA key algorithm = %v, want ECDSA", c.PublicKeyAlgorithm)
	}
	approx(t, "CA NotBefore", c.NotBefore, testNow.Add(-backdate))
	approx(t, "CA NotAfter", c.NotAfter, testNow.Add(caValidity))
}

func TestMintHubClient(t *testing.T) {
	ca, _ := MintCA(testNow)
	leaf, err := ca.MintHubClient(testNow)
	if err != nil {
		t.Fatalf("MintHubClient: %v", err)
	}
	if leaf.Cert.IsCA {
		t.Error("hub leaf IsCA = true")
	}
	if !hasExtUsage(leaf.Cert, x509.ExtKeyUsageClientAuth) {
		t.Error("hub leaf missing ClientAuth")
	}
	if hasExtUsage(leaf.Cert, x509.ExtKeyUsageServerAuth) {
		t.Error("hub leaf must not have ServerAuth")
	}
	approx(t, "leaf NotBefore", leaf.Cert.NotBefore, testNow.Add(-backdate))
	approx(t, "leaf NotAfter", leaf.Cert.NotAfter, testNow.Add(leafValidity))
}

func TestMintAgentServerSAN(t *testing.T) {
	ca, _ := MintCA(testNow)

	ipLeaf, err := ca.MintAgentServer(testNow, "192.0.2.10")
	if err != nil {
		t.Fatalf("MintAgentServer(ip): %v", err)
	}
	if !hasExtUsage(ipLeaf.Cert, x509.ExtKeyUsageServerAuth) {
		t.Error("agent leaf missing ServerAuth")
	}
	if !sanMatches(ipLeaf.Cert, "192.0.2.10") {
		t.Errorf("IP SAN not set: IPs=%v", ipLeaf.Cert.IPAddresses)
	}
	if len(ipLeaf.Cert.DNSNames) != 0 {
		t.Errorf("IP host should not set DNSNames, got %v", ipLeaf.Cert.DNSNames)
	}

	dnsLeaf, err := ca.MintAgentServer(testNow, "agent.lan")
	if err != nil {
		t.Fatalf("MintAgentServer(dns): %v", err)
	}
	if !sanMatches(dnsLeaf.Cert, "agent.lan") {
		t.Errorf("DNS SAN not set: DNS=%v", dnsLeaf.Cert.DNSNames)
	}
	if len(dnsLeaf.Cert.IPAddresses) != 0 {
		t.Errorf("DNS host should not set IPAddresses, got %v", dnsLeaf.Cert.IPAddresses)
	}
}

func TestMintLeafRequiresCAKey(t *testing.T) {
	ca, _ := MintCA(testNow)
	ca.Key = nil // simulate ca.key moved off-machine
	if _, err := ca.MintHubClient(testNow); err == nil {
		t.Error("expected error minting without ca.key")
	}
}

func TestBundleRoundTrip(t *testing.T) {
	ca, _ := MintCA(testNow)
	leaf, _ := ca.MintAgentServer(testNow, "agent.lan")

	pemBytes, err := WriteBundle(leaf, ca.Cert)
	if err != nil {
		t.Fatalf("WriteBundle: %v", err)
	}
	b, err := ParseBundle(pemBytes)
	if err != nil {
		t.Fatalf("ParseBundle: %v", err)
	}
	if !b.Cert.Equal(leaf.Cert) {
		t.Error("round-tripped leaf differs")
	}
	if len(b.CAs) != 1 || !b.CAs[0].Equal(ca.Cert) {
		t.Errorf("round-tripped CAs = %d, want the one CA", len(b.CAs))
	}
	if b.TLSCert.Leaf == nil || b.TLSCert.PrivateKey == nil {
		t.Error("TLSCert not populated")
	}
	if b.ClientCAPool() == nil {
		t.Error("ClientCAPool is nil")
	}
}

func TestParseBundleRejects(t *testing.T) {
	ca, _ := MintCA(testNow)
	leaf, _ := ca.MintAgentServer(testNow, "agent.lan")

	// Only a leaf, no CA.
	leafOnly := certToPEM(leaf.Cert)
	keyPEM, _ := keyToPEM(leaf.Key)
	if _, err := ParseBundle(append(leafOnly, keyPEM...)); err == nil {
		t.Error("expected error for bundle with no CA cert")
	}

	// Mismatched key (a different leaf's key).
	other, _ := ca.MintAgentServer(testNow, "agent.lan")
	otherKey, _ := keyToPEM(other.Key)
	bad := append(append(certToPEM(leaf.Cert), otherKey...), certToPEM(ca.Cert)...)
	if _, err := ParseBundle(bad); err == nil {
		t.Error("expected key-possession failure for mismatched key")
	}

	// Garbage.
	if _, err := ParseBundle([]byte("not pem")); err == nil {
		t.Error("expected error for non-PEM input")
	}
}

func TestNeedsRenewal(t *testing.T) {
	ca, _ := MintCA(testNow)
	leaf, _ := ca.MintHubClient(testNow)

	if needsRenewal(leaf.Cert, testNow) {
		t.Error("fresh 10y leaf should not need renewal")
	}
	// 30 days before expiry: inside the 90-day window.
	near := leaf.Cert.NotAfter.Add(-30 * 24 * time.Hour)
	if !needsRenewal(leaf.Cert, near) {
		t.Error("leaf 30d from expiry should need renewal")
	}
}

// --- Bootstrap orchestration ---

func kinds(events []Event) []EventKind {
	out := make([]EventKind, len(events))
	for i, e := range events {
		out[i] = e.Kind
	}
	return out
}

func hasKind(events []Event, k EventKind) bool {
	for _, e := range events {
		if e.Kind == k {
			return true
		}
	}
	return false
}

func TestBootstrapMintsThenIdempotent(t *testing.T) {
	dir := t.TempDir()
	agents := []AgentRef{{Name: "home", Host: "10.0.0.5"}}

	ev, err := Bootstrap(dir, agents, testNow)
	if err != nil {
		t.Fatalf("first Bootstrap: %v", err)
	}
	want := []EventKind{MintedCA, MintedHub, MintedBundle}
	if got := kinds(ev); len(got) != 3 || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
		t.Fatalf("first run events = %v, want %v", got, want)
	}
	for _, f := range []string{"ca.crt", "ca.key", "hub.crt", "hub.key", filepath.Join("agents", "home", "bundle.pem")} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Errorf("expected %s to exist: %v", f, err)
		}
	}

	// Second run mints nothing.
	ev2, err := Bootstrap(dir, agents, testNow)
	if err != nil {
		t.Fatalf("second Bootstrap: %v", err)
	}
	if len(ev2) != 0 {
		t.Errorf("second run events = %v, want none", kinds(ev2))
	}
}

func TestBootstrapAddAgent(t *testing.T) {
	dir := t.TempDir()
	if _, err := Bootstrap(dir, []AgentRef{{Name: "home", Host: "10.0.0.5"}}, testNow); err != nil {
		t.Fatalf("seed Bootstrap: %v", err)
	}
	ev, err := Bootstrap(dir, []AgentRef{
		{Name: "home", Host: "10.0.0.5"},
		{Name: "work", Host: "10.0.0.6"},
	}, testNow)
	if err != nil {
		t.Fatalf("add-agent Bootstrap: %v", err)
	}
	if got := kinds(ev); len(got) != 1 || got[0] != MintedBundle {
		t.Fatalf("add-agent events = %v, want only minted-bundle", got)
	}
	if ev[0].Name != "work" {
		t.Errorf("minted bundle for %q, want work", ev[0].Name)
	}
}

func TestBootstrapSANChange(t *testing.T) {
	dir := t.TempDir()
	if _, err := Bootstrap(dir, []AgentRef{{Name: "home", Host: "10.0.0.5"}}, testNow); err != nil {
		t.Fatalf("seed Bootstrap: %v", err)
	}
	ev, err := Bootstrap(dir, []AgentRef{{Name: "home", Host: "10.0.0.9"}}, testNow)
	if err != nil {
		t.Fatalf("SAN-change Bootstrap: %v", err)
	}
	if !hasKind(ev, RemintedSAN) {
		t.Fatalf("events = %v, want reminted-san", kinds(ev))
	}
	// The new bundle's leaf must carry the new SAN.
	b, err := os.ReadFile(filepath.Join(dir, "agents", "home", "bundle.pem"))
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := firstCert(b)
	if !sanMatches(leaf, "10.0.0.9") {
		t.Error("re-minted bundle does not carry the new host SAN")
	}
}

func TestBootstrapCAKeyMissing(t *testing.T) {
	dir := t.TempDir()
	if _, err := Bootstrap(dir, []AgentRef{{Name: "home", Host: "10.0.0.5"}}, testNow); err != nil {
		t.Fatalf("seed Bootstrap: %v", err)
	}
	if err := os.Remove(filepath.Join(dir, "ca.key")); err != nil {
		t.Fatal(err)
	}
	ev, err := Bootstrap(dir, []AgentRef{
		{Name: "home", Host: "10.0.0.5"},
		{Name: "work", Host: "10.0.0.6"},
	}, testNow)
	if err != nil {
		t.Fatalf("ca.key-missing Bootstrap: %v", err)
	}
	if !hasKind(ev, CAKeyMissing) {
		t.Fatalf("events = %v, want ca-key-missing", kinds(ev))
	}
	if _, err := os.Stat(filepath.Join(dir, "agents", "work", "bundle.pem")); err == nil {
		t.Error("work bundle should not be minted without ca.key")
	}
}

func TestBootstrapOrphan(t *testing.T) {
	dir := t.TempDir()
	if _, err := Bootstrap(dir, []AgentRef{{Name: "home", Host: "10.0.0.5"}}, testNow); err != nil {
		t.Fatalf("seed Bootstrap: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "agents", "ghost"), 0o700); err != nil {
		t.Fatal(err)
	}
	ev, err := Bootstrap(dir, []AgentRef{{Name: "home", Host: "10.0.0.5"}}, testNow)
	if err != nil {
		t.Fatalf("orphan Bootstrap: %v", err)
	}
	if !hasKind(ev, OrphanedAgent) {
		t.Fatalf("events = %v, want orphaned-agent", kinds(ev))
	}
}

func TestBootstrapRenewal(t *testing.T) {
	dir := t.TempDir()
	if _, err := Bootstrap(dir, []AgentRef{{Name: "home", Host: "10.0.0.5"}}, testNow); err != nil {
		t.Fatalf("seed Bootstrap: %v", err)
	}
	// Jump to within the 90-day window of the 10-year leaves.
	later := testNow.Add(leafValidity - 30*24*time.Hour)
	ev, err := Bootstrap(dir, []AgentRef{{Name: "home", Host: "10.0.0.5"}}, later)
	if err != nil {
		t.Fatalf("renewal Bootstrap: %v", err)
	}
	if !hasKind(ev, Renewed) {
		t.Fatalf("events = %v, want renewed", kinds(ev))
	}
}

func TestBootstrapRefusesOrphanedCAKey(t *testing.T) {
	dir := t.TempDir()
	if _, err := Bootstrap(dir, []AgentRef{{Name: "home", Host: "10.0.0.5"}}, testNow); err != nil {
		t.Fatalf("seed Bootstrap: %v", err)
	}
	keyBefore, err := os.ReadFile(filepath.Join(dir, "ca.key"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "ca.crt")); err != nil {
		t.Fatal(err)
	}
	if _, err := Bootstrap(dir, []AgentRef{{Name: "home", Host: "10.0.0.5"}}, testNow); err == nil {
		t.Fatal("Bootstrap with ca.key but no ca.crt succeeded, want an error")
	}
	keyAfter, err := os.ReadFile(filepath.Join(dir, "ca.key"))
	if err != nil || string(keyAfter) != string(keyBefore) {
		t.Error("the surviving ca.key was overwritten")
	}
}

func TestBootstrapNewCARemintsOldLeaves(t *testing.T) {
	dir := t.TempDir()
	agents := []AgentRef{{Name: "home", Host: "10.0.0.5"}}
	if _, err := Bootstrap(dir, agents, testNow); err != nil {
		t.Fatalf("seed Bootstrap: %v", err)
	}
	for _, f := range []string{"ca.crt", "ca.key"} {
		if err := os.Remove(filepath.Join(dir, f)); err != nil {
			t.Fatal(err)
		}
	}
	ev, err := Bootstrap(dir, agents, testNow)
	if err != nil {
		t.Fatalf("new-CA Bootstrap: %v", err)
	}
	if !hasKind(ev, MintedCA) || !hasKind(ev, MintedHub) || !hasKind(ev, RemintedCA) {
		t.Fatalf("events = %v, want minted-ca, minted-hub and reminted-ca", kinds(ev))
	}
	caPEM, _ := os.ReadFile(filepath.Join(dir, "ca.crt"))
	ca, _ := firstCert(caPEM)
	for _, f := range []string{"hub.crt", filepath.Join("agents", "home", "bundle.pem")} {
		b, _ := os.ReadFile(filepath.Join(dir, f))
		leaf, _ := firstCert(b)
		if err := leaf.CheckSignatureFrom(ca); err != nil {
			t.Errorf("%s does not chain to the new CA: %v", f, err)
		}
	}
	// Settled: the next pass mints nothing.
	if ev, err := Bootstrap(dir, agents, testNow); err != nil || len(ev) != 0 {
		t.Errorf("follow-up Bootstrap: events=%v err=%v, want none", kinds(ev), err)
	}
}

func TestBootstrapKeepsLeavesDuringRollover(t *testing.T) {
	agents := []AgentRef{{Name: "home", Host: "10.0.0.5"}}
	for _, newFirst := range []bool{true, false} {
		dir := t.TempDir()
		if _, err := Bootstrap(dir, agents, testNow); err != nil {
			t.Fatalf("seed Bootstrap: %v", err)
		}
		oldPEM, err := os.ReadFile(filepath.Join(dir, "ca.crt"))
		if err != nil {
			t.Fatal(err)
		}
		next, err := MintCA(testNow)
		if err != nil {
			t.Fatal(err)
		}
		keyPEM, err := keyToPEM(next.Key)
		if err != nil {
			t.Fatal(err)
		}
		// Hand-made rollover: both CAs trusted, the new key signs, in either order.
		pool := append(certToPEM(next.Cert), oldPEM...)
		if !newFirst {
			pool = append(append([]byte{}, oldPEM...), certToPEM(next.Cert)...)
		}
		if err := os.WriteFile(filepath.Join(dir, "ca.crt"), pool, pubPerm); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "ca.key"), keyPEM, privPerm); err != nil {
			t.Fatal(err)
		}
		ev, err := Bootstrap(dir, agents, testNow)
		if err != nil {
			t.Fatalf("newFirst=%v: Bootstrap: %v", newFirst, err)
		}
		if len(ev) != 0 {
			t.Errorf("newFirst=%v: events = %v, want none: leaves from the old CA still verify", newFirst, kinds(ev))
		}

		// A bundle minted mid-rollover must trust both CAs: hub.crt still chains to the old one.
		grown := append([]AgentRef{{Name: "attic", Host: "10.0.0.6"}}, agents...)
		if _, err := Bootstrap(dir, grown, testNow); err != nil {
			t.Fatalf("newFirst=%v: Bootstrap with a new agent: %v", newFirst, err)
		}
		bundlePEM, err := os.ReadFile(filepath.Join(dir, "agents", "attic", "bundle.pem"))
		if err != nil {
			t.Fatal(err)
		}
		bundle, err := ParseBundle(bundlePEM)
		if err != nil {
			t.Fatalf("newFirst=%v: ParseBundle: %v", newFirst, err)
		}
		if len(bundle.CAs) != 2 {
			t.Errorf("newFirst=%v: bundle carries %d CAs, want both", newFirst, len(bundle.CAs))
		}
		hubPEM, err := os.ReadFile(filepath.Join(dir, "hub.crt"))
		if err != nil {
			t.Fatal(err)
		}
		hubCert, err := firstCert(hubPEM)
		if err != nil {
			t.Fatal(err)
		}
		if err := verifyChain(hubCert, bundle.ClientCAPool(), x509.ExtKeyUsageClientAuth, testNow); err != nil {
			t.Errorf("newFirst=%v: the new bundle rejects the hub's client cert: %v", newFirst, err)
		}
	}
}

func TestBootstrapRemintsMissingHubKey(t *testing.T) {
	dir := t.TempDir()
	if _, err := Bootstrap(dir, nil, testNow); err != nil {
		t.Fatalf("seed Bootstrap: %v", err)
	}
	if err := os.Remove(filepath.Join(dir, "hub.key")); err != nil {
		t.Fatal(err)
	}
	ev, err := Bootstrap(dir, nil, testNow)
	if err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	if !hasKind(ev, MintedHub) {
		t.Fatalf("events = %v, want minted-hub", kinds(ev))
	}
	if _, _, err := LoadHubClient(dir); err != nil {
		t.Errorf("hub client still unusable: %v", err)
	}
}

func TestBootstrapRejectsMismatchedCAKey(t *testing.T) {
	dir := t.TempDir()
	if _, err := Bootstrap(dir, nil, testNow); err != nil {
		t.Fatalf("seed Bootstrap: %v", err)
	}
	other, err := MintCA(testNow)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := keyToPEM(other.Key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ca.key"), keyPEM, privPerm); err != nil {
		t.Fatal(err)
	}
	if _, err := Bootstrap(dir, nil, testNow); err == nil {
		t.Fatal("Bootstrap accepted a ca.key from another CA")
	}
}

func TestBootstrapUnreadableCAKeyIsAnError(t *testing.T) {
	dir := t.TempDir()
	if _, err := Bootstrap(dir, nil, testNow); err != nil {
		t.Fatalf("seed Bootstrap: %v", err)
	}
	// A bind mount of a missing host path leaves a directory where the key should be.
	keyPath := filepath.Join(dir, "ca.key")
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(keyPath, 0o700); err != nil {
		t.Fatal(err)
	}
	ev, err := Bootstrap(dir, nil, testNow)
	if err == nil {
		t.Fatalf("Bootstrap succeeded with events %v, want a read error", kinds(ev))
	}
}

func TestSANMatchIgnoresCase(t *testing.T) {
	ca, err := MintCA(testNow)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := ca.MintAgentServer(testNow, "server.lan")
	if err != nil {
		t.Fatal(err)
	}
	if !sanMatches(leaf.Cert, "Server.LAN") {
		t.Error("a host differing only in case does not match")
	}
}

func TestWriteFileOverwriteLeavesNoTemp(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "k.pem")

	if err := writeFile(path, []byte("first"), privPerm); err != nil {
		t.Fatalf("first write: %v", err)
	}
	if err := writeFile(path, []byte("second"), privPerm); err != nil {
		t.Fatalf("overwrite: %v", err)
	}

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	if string(got) != "second" {
		t.Fatalf("content = %q, want %q", got, "second")
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "k.pem" {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("dir contents = %v, want exactly [k.pem]", names)
	}
}

func TestParseBundleLeafOlderThanCA(t *testing.T) {
	ca, err := MintCA(testNow)
	if err != nil {
		t.Fatal(err)
	}
	other, err := MintCA(testNow.Add(-365 * 24 * time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	// Minted within the backdate window of the CA, as with one made by hand.
	leaf, err := ca.MintAgentServer(testNow.Add(-time.Hour), "192.0.2.10")
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := keyToPEM(leaf.Key)
	if err != nil {
		t.Fatal(err)
	}
	bundle := append(certToPEM(leaf.Cert), keyPEM...)
	bundle = append(bundle, certToPEM(other.Cert)...)
	if _, err := ParseBundle(bundle); err == nil {
		t.Error("accepted a leaf no bundled CA signed")
	}
	if _, err := ParseBundle(append(bundle, certToPEM(ca.Cert)...)); err != nil {
		t.Errorf("ParseBundle: %v, want accepted: both certs are valid today", err)
	}
}
