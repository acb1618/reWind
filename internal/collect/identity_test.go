package collect

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/rewind-project/rewind/internal/model"
)

func TestIdentityCollector_Available(t *testing.T) {
	c := &IdentityCollector{}
	if !c.Available() {
		t.Fatalf("Available() = false, want true")
	}
}

func TestIdentityCollector_Collect(t *testing.T) {
	passwd := readFixture(t, "testdata/etc-passwd.txt")
	group := readFixture(t, "testdata/etc-group.txt")
	sudoers := readFixture(t, "testdata/sudoers.d-app.txt")
	mainSudoers := readFixture(t, "testdata/etc-sudoers.txt")
	aliceKeys := readFixture(t, "testdata/alice-authorized_keys.txt")

	c := &IdentityCollector{
		readFile: fixtureReadFile(map[string][]byte{
			"/etc/passwd":                      passwd,
			"/etc/group":                       group,
			"/etc/sudoers":                     mainSudoers,
			"/etc/sudoers.d/app":               sudoers,
			"/home/alice/.ssh/authorized_keys": aliceKeys,
		}),
		readDir: fixtureReadDir(map[string][]os.DirEntry{
			"/etc/sudoers.d": {fixtureDirEntry{name: "app"}},
		}),
	}

	f, err := c.Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if f.Status != model.FacetOK {
		t.Fatalf("status = %v, want ok (err=%q)", f.Status, f.Err)
	}
	if err := model.ValidateFacet(f); err != nil {
		t.Fatalf("ValidateFacet: %v", err)
	}

	got := itemsByKey(f)

	if it, ok := got["identity:user:alice"]; !ok {
		t.Errorf("missing alice user item")
	} else if it.Attrs["uid"] != "1000" || it.Attrs["home"] != "/home/alice" || it.Attrs["shell"] != "/bin/bash" {
		t.Errorf("alice attrs wrong: %+v", it.Attrs)
	}
	if it, ok := got["identity:group:sudo"]; !ok || it.Attrs["members"] != "alice" {
		t.Errorf("missing/wrong sudo group: %+v", it)
	}
	if it, ok := got["identity:group:docker"]; !ok || it.Attrs["members"] != "alice,bob" {
		t.Errorf("missing/wrong docker group: %+v", it)
	}
	if it, ok := got["identity:sudoers:/etc/sudoers.d/app"]; !ok || !strings.Contains(it.Attrs["content"], "deploy.sh") {
		t.Errorf("missing/wrong sudoers drop-in item: %+v", it)
	}
	// /etc/sudoers itself is collected alongside the drop-ins: a
	// visudo edit to it is the highest-severity privilege change on
	// the box, and it used to be invisible.
	if it, ok := got["identity:sudoers:/etc/sudoers"]; !ok {
		t.Errorf("missing /etc/sudoers item")
	} else if it.Attrs[string(model.AttrStorage)] != model.StorageContent ||
		!strings.Contains(it.Attrs["content"], "%sudo\tALL=(ALL:ALL) ALL") {
		t.Errorf("wrong /etc/sudoers item: %+v", it.Attrs)
	}

	var sshKeyItems []model.Item
	for k, it := range got {
		if strings.HasPrefix(string(k), "identity:sshkey:alice:") {
			sshKeyItems = append(sshKeyItems, it)
		}
	}
	if len(sshKeyItems) != 2 {
		t.Fatalf("got %d ssh key items for alice, want 2 (items=%v)", len(sshKeyItems), sshKeyItems)
	}
	for _, it := range sshKeyItems {
		if !strings.HasPrefix(it.Attrs["fingerprint"], "SHA256:") {
			t.Errorf("fingerprint %q missing SHA256: prefix", it.Attrs["fingerprint"])
		}
	}

	f2, err := c.Collect(context.Background())
	if err != nil {
		t.Fatalf("second Collect: %v", err)
	}
	if f.Digest != f2.Digest {
		t.Fatalf("digest not stable across identical collections: %s != %s", f.Digest, f2.Digest)
	}
}

// TestIdentityCollector_NeverEmitsSecretMaterial is the exit-gate
// test: a fixture /etc/passwd carrying a legacy password hash and an
// authorized_keys file carrying real-looking key material must never
// have either value show up anywhere in the collected facet.
func TestIdentityCollector_NeverEmitsSecretMaterial(t *testing.T) {
	const plantedHash = "$6$roundsPLANTEDHASHSHOULDNEVERAPPEAR$abcdef"
	const plantedKeyBlob = "dGhpcy1pcy1mYWtlLWtleS1tYXRlcmlhbC1ub3QtYS1yZWFsLWtleQ=="
	const plantedSudoersSecret = "PLANTEDSUDOERSPASSWORDVALUE"
	const plantedMainSudoersSecret = "PLANTEDMAINSUDOERSPASSWORDVALUE"

	passwd := []byte("root:" + plantedHash + ":0:0:root:/root:/bin/bash\n")
	authKeys := []byte("ssh-ed25519 " + plantedKeyBlob + " root@build\n")
	// A sudoers file whose command carries a credential. The
	// NOPASSWD rule itself is configuration and must survive; the
	// credential must not.
	sudoers := []byte("app ALL=(ALL) NOPASSWD: /usr/bin/deploy\n" +
		"Defaults passwd_tries=3\n" +
		"app ALL=(ALL) /usr/bin/mysql --password=" + plantedSudoersSecret + "\n")
	// /etc/sudoers goes through the same redactor as the drop-ins,
	// so a credential written into the main file must not survive
	// either.
	mainSudoers := []byte("Defaults\tenv_reset\n" +
		"root\tALL=(ALL:ALL) ALL\n" +
		"Defaults env_keep += \"REGISTRY_PASSWORD=" + plantedMainSudoersSecret + "\"\n")

	c := &IdentityCollector{
		readFile: fixtureReadFile(map[string][]byte{
			"/etc/passwd":                passwd,
			"/root/.ssh/authorized_keys": authKeys,
			"/etc/sudoers":               mainSudoers,
			"/etc/sudoers.d/app":         sudoers,
		}),
		readDir: fixtureReadDir(map[string][]os.DirEntry{
			"/etc/sudoers.d": {fixtureDirEntry{name: "app"}},
		}),
	}

	f, err := c.Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if err := model.ValidateFacet(f); err != nil {
		t.Fatalf("ValidateFacet: %v", err)
	}

	// The sudoers file must still be readable configuration: the
	// NOPASSWD rule is exactly the kind of privilege change rewind
	// exists to report, and redacting it away would be a regression
	// dressed up as caution.
	sudoersItem, ok := itemsByKey(f)["identity:sudoers:/etc/sudoers.d/app"]
	if !ok {
		t.Fatal("the sudoers file produced no item")
	}
	if !strings.Contains(sudoersItem.Attrs["content"], "NOPASSWD: /usr/bin/deploy") {
		t.Errorf("the NOPASSWD rule was redacted away: %q", sudoersItem.Attrs["content"])
	}
	if _, ok := itemsByKey(f)["identity:sudoers:/etc/sudoers"]; !ok {
		t.Fatal("/etc/sudoers produced no item")
	}

	for _, it := range f.Items {
		for k, v := range it.Attrs {
			if strings.Contains(v, plantedHash) {
				t.Fatalf("item %s attr %s leaked the planted password hash: %q", it.Key, k, v)
			}
			if strings.Contains(v, plantedKeyBlob) {
				t.Fatalf("item %s attr %s leaked the planted key material: %q", it.Key, k, v)
			}
			if strings.Contains(v, plantedSudoersSecret) {
				t.Fatalf("item %s attr %s leaked the planted sudoers credential: %q", it.Key, k, v)
			}
			if strings.Contains(v, plantedMainSudoersSecret) {
				t.Fatalf("item %s attr %s leaked the planted /etc/sudoers credential: %q", it.Key, k, v)
			}
		}
		for k, v := range it.Meta {
			if strings.Contains(v, plantedHash) || strings.Contains(v, plantedKeyBlob) {
				t.Fatalf("item %s meta %s leaked secret material: %q", it.Key, k, v)
			}
		}
	}
}
