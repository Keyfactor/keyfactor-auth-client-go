// Copyright 2026 Keyfactor
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package auth_providers_test

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Keyfactor/keyfactor-auth-client-go/auth_providers"
	"github.com/jcmturner/gokrb5/v8/iana/etypeID"
	"github.com/jcmturner/gokrb5/v8/iana/nametype"
	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/spnego"
	"github.com/jcmturner/gokrb5/v8/types"
)

// These tests cover CommandAuthConfigKerberos reusing one Kerberos client
// instead of logging in to the KDC on every GetHttpClient() call. They run
// offline: the KDC is the localhost fake KDC from
// auth_kerberos_fakekdc_test.go, which issues real tickets, and the Command
// server is an httptest server behind gokrb5's server-side SPNEGO handler, so
// a request only gets through with a valid Kerberos token.

const (
	cacheTestSPN      = "HTTP/command.test.gokrb5"
	cacheTestUser     = "alice"
	cacheTestPassword = "test-only-password"
)

// newServiceKeytab returns a keytab with the key of cacheTestSPN.
func newServiceKeytab(t *testing.T) *keytab.Keytab {
	t.Helper()
	kt := keytab.New()
	if err := kt.AddEntry(
		cacheTestSPN, fakeKrbRealm, "test-only-service-key", time.Now(), 1, etypeID.AES256_CTS_HMAC_SHA1_96,
	); err != nil {
		t.Fatalf("failed to add service keytab entry: %v", err)
	}
	return kt
}

// writeClientKeytab writes a keytab for cacheTestUser whose key is derived
// from cacheTestPassword, so the serving fake KDC accepts it.
func writeClientKeytab(t *testing.T) string {
	t.Helper()
	kt := keytab.New()
	if err := kt.AddEntry(
		cacheTestUser, fakeKrbRealm, cacheTestPassword, time.Now(), 1, etypeID.AES256_CTS_HMAC_SHA1_96,
	); err != nil {
		t.Fatalf("failed to add client keytab entry: %v", err)
	}
	b, err := kt.Marshal()
	if err != nil {
		t.Fatalf("failed to marshal client keytab: %v", err)
	}
	p := filepath.Join(t.TempDir(), "alice.keytab")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatalf("failed to write client keytab: %v", err)
	}
	return p
}

// spnegoCommandServer is a fake Command server that only answers requests
// whose SPNEGO token verifies with serviceKT. It counts those requests.
func spnegoCommandServer(t *testing.T, serviceKT *keytab.Keytab) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var authed atomic.Int32
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authed.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("x-keyfactor-product-version", "99.9.9")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`["endpoint1"]`))
	})
	srv := httptest.NewTLSServer(spnego.SPNEGOKRB5Authenticate(inner, serviceKT))
	t.Cleanup(srv.Close)
	return srv, &authed
}

// cacheTestConfig returns a password-mode Kerberos config for the Command
// server at host, with krb5.conf pointing at kdcAddr.
func cacheTestConfig(t *testing.T, kdcAddr, host string) *auth_providers.CommandAuthConfigKerberos {
	t.Helper()
	cfg := auth_providers.NewKerberosAuthenticatorBuilder().
		WithUsername(cacheTestUser).
		WithPassword(cacheTestPassword).
		WithRealm(fakeKrbRealm).
		WithConfigPath(writeFakeKrb5Conf(t, kdcAddr)).
		WithSPN(cacheTestSPN)
	cfg.WithCommandHostName(host).
		WithCommandAPIPath("KeyfactorAPI").
		WithSkipVerify(true)
	return cfg
}

// getStatus sends a GET through c and returns the response status code. It
// does not use t, so it can run in other goroutines.
func getStatus(c *http.Client, url string) (int, error) {
	resp, err := c.Get(url)
	if err != nil {
		return 0, err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode, nil
}

// TestKerberosGetHttpClient_LogsInOnce checks that repeated GetHttpClient()
// and Build() calls make one AS exchange in total, share one transport, and
// don't start a goroutine per call. Each call still returns its own
// *http.Client. GetHttpClient() used to build a new gokrb5 client and log in
// on every call, which also left a TGT renewal goroutine behind each time.
func TestKerberosGetHttpClient_LogsInOnce(t *testing.T) {
	for _, mode := range []string{"password", "keytab"} {
		t.Run(mode, func(t *testing.T) {
			isolateKerberosTestEnv(t)
			kdc := startServingFakeKDC(t, cacheTestPassword, newServiceKeytab(t))
			cfg := cacheTestConfig(t, kdc.addr, "command.example.test")
			if mode == "keytab" {
				cfg.Password = ""
				cfg.WithKeytabPath(writeClientKeytab(t))
			}

			first, err := cfg.GetHttpClient()
			if err != nil {
				t.Fatalf("first GetHttpClient() failed: %v", err)
			}
			if n := kdc.asReqCount(); n != 1 {
				t.Fatalf("first GetHttpClient() made %d AS exchanges, want 1", n)
			}

			goroutinesBefore := runtime.NumGoroutine()
			const calls = 20
			for i := 0; i < calls; i++ {
				c, err := cfg.GetHttpClient()
				if err != nil {
					t.Fatalf("GetHttpClient() call %d failed: %v", i+2, err)
				}
				if c == first {
					t.Fatalf("GetHttpClient() returned the same *http.Client twice; each call must get its own")
				}
				if c.Transport != first.Transport {
					t.Fatalf("GetHttpClient() call %d built a new transport instead of reusing the cached one", i+2)
				}
				if c.Timeout != 0 {
					t.Fatalf("GetHttpClient() call %d: Timeout = %s, want 0; a change by an earlier caller leaked", i+2, c.Timeout)
				}
				// A caller changing its own client must not affect the next one.
				c.Timeout = time.Minute
			}
			authy, err := cfg.Build()
			if err != nil {
				t.Fatalf("Build() failed: %v", err)
			}
			bc, _ := authy.GetHttpClient()
			if bc.Transport != first.Transport {
				t.Errorf("Build() did not reuse the cached transport")
			}
			if n := kdc.asReqCount(); n != 1 {
				t.Errorf("%d more GetHttpClient() calls and a Build() made %d AS exchanges in total, want 1", calls, n)
			}
			// The old code started one TGT renewal goroutine per call.
			if d := runtime.NumGoroutine() - goroutinesBefore; d > 2 {
				t.Errorf("goroutines grew by %d over %d cached GetHttpClient() calls, want no growth", d, calls)
			}
		})
	}
}

// TestKerberosAuthenticate_ThenRequests_LogInOnce checks the SDK pattern:
// Authenticate() once, then GetHttpClient() for every request. All of it
// costs one AS exchange and one TGS exchange, and every request carries a
// valid SPNEGO token.
func TestKerberosAuthenticate_ThenRequests_LogInOnce(t *testing.T) {
	isolateKerberosTestEnv(t)
	serviceKT := newServiceKeytab(t)
	kdc := startServingFakeKDC(t, cacheTestPassword, serviceKT)
	srv, authed := spnegoCommandServer(t, serviceKT)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("failed to parse test server URL: %v", err)
	}
	cfg := cacheTestConfig(t, kdc.addr, u.Host)

	if err := cfg.Authenticate(); err != nil {
		t.Fatalf("Authenticate() failed: %v", err)
	}
	if v := cfg.GetCommandVersion(); v != "99.9.9" {
		t.Errorf("GetCommandVersion() = %q, want %q", v, "99.9.9")
	}
	if cfg.HttpClient == nil {
		t.Fatalf("Authenticate() did not set HttpClient")
	}
	authTransport := cfg.HttpClient.Transport

	const requests = 5
	for i := 0; i < requests; i++ {
		c, err := cfg.GetHttpClient()
		if err != nil {
			t.Fatalf("GetHttpClient() for request %d failed: %v", i, err)
		}
		if c.Transport != authTransport {
			t.Fatalf("GetHttpClient() for request %d did not reuse the client Authenticate() used", i)
		}
		status, err := getStatus(c, srv.URL+"/KeyfactorAPI/Certificates")
		if err != nil {
			t.Fatalf("request %d failed: %v", i, err)
		}
		if status != http.StatusOK {
			t.Fatalf("request %d: status %d, want 200 (SPNEGO rejected)", i, status)
		}
	}

	if n := kdc.asReqCount(); n != 1 {
		t.Errorf("Authenticate() and %d requests made %d AS exchanges, want 1", requests, n)
	}
	if n := kdc.tgsReqCount(); n != 1 {
		t.Errorf("Authenticate() and %d requests made %d TGS exchanges, want 1 (gokrb5 caches the service ticket)", requests, n)
	}
	if n := authed.Load(); n != requests+1 {
		t.Errorf("Command server saw %d SPNEGO-authenticated requests, want %d", n, requests+1)
	}
}

// TestKerberosGetHttpClient_ConcurrentCallsLogInOnce starts many goroutines
// that each call GetHttpClient() and send a request at the same time, on a
// config that has not logged in yet. They must share one client built with
// one AS exchange. Run it with -race.
func TestKerberosGetHttpClient_ConcurrentCallsLogInOnce(t *testing.T) {
	isolateKerberosTestEnv(t)
	serviceKT := newServiceKeytab(t)
	kdc := startServingFakeKDC(t, cacheTestPassword, serviceKT)
	srv, authed := spnegoCommandServer(t, serviceKT)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("failed to parse test server URL: %v", err)
	}
	cfg := cacheTestConfig(t, kdc.addr, u.Host)

	const workers = 16
	var (
		start      = make(chan struct{})
		wg         sync.WaitGroup
		transports = make([]http.RoundTripper, workers)
		errs       = make([]error, workers)
	)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			c, err := cfg.GetHttpClient()
			if err != nil {
				errs[i] = err
				return
			}
			transports[i] = c.Transport
			status, err := getStatus(c, srv.URL+"/KeyfactorAPI/Certificates")
			if err != nil {
				errs[i] = err
				return
			}
			if status != http.StatusOK {
				errs[i] = fmt.Errorf("status %d, want 200 (SPNEGO rejected)", status)
			}
		}(i)
	}
	close(start)
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Errorf("worker %d: %v", i, err)
		}
	}
	for i, tr := range transports {
		if tr != transports[0] {
			t.Errorf("worker %d got a different transport; concurrent callers must share one client", i)
		}
	}
	if n := kdc.asReqCount(); n != 1 {
		t.Errorf("%d concurrent GetHttpClient() calls made %d AS exchanges, want 1", workers, n)
	}
	if n := authed.Load(); n != workers {
		t.Errorf("Command server saw %d SPNEGO-authenticated requests, want %d", n, workers)
	}
	t.Logf("TGS exchanges: %d (concurrent first requests may each fetch the service ticket)", kdc.tgsReqCount())
}

// TestKerberosGetHttpClient_FailedLoginIsNotCached checks that a failed login
// is returned and not cached: the next call logs in again, and once a login
// succeeds the client is reused.
func TestKerberosGetHttpClient_FailedLoginIsNotCached(t *testing.T) {
	isolateKerberosTestEnv(t)
	kdc := startServingFakeKDC(t, cacheTestPassword, newServiceKeytab(t))
	kdc.dropAS.Store(1) // the first AS-REQ gets no answer
	cfg := cacheTestConfig(t, kdc.addr, "command.example.test")

	if _, err := cfg.GetHttpClient(); err == nil || !strings.Contains(err.Error(), "failed to login to Kerberos") {
		t.Fatalf("first GetHttpClient() error = %v, want a Kerberos login error", err)
	}
	if n := kdc.asReqCount(); n != 1 {
		t.Fatalf("first GetHttpClient() made %d AS exchanges, want 1", n)
	}

	c, err := cfg.GetHttpClient()
	if err != nil {
		t.Fatalf("second GetHttpClient() did not retry the login: %v", err)
	}
	if n := kdc.asReqCount(); n != 2 {
		t.Fatalf("after the retry the KDC saw %d AS exchanges, want 2", n)
	}

	again, err := cfg.GetHttpClient()
	if err != nil {
		t.Fatalf("third GetHttpClient() failed: %v", err)
	}
	if again.Transport != c.Transport {
		t.Errorf("the client from the successful retry was not cached")
	}
	if n := kdc.asReqCount(); n != 2 {
		t.Errorf("third GetHttpClient() logged in again: %d AS exchanges, want 2", n)
	}
}

// TestKerberosGetHttpClient_ConfigChangeRebuilds checks how the cache follows
// config changes. Writing the same value changes nothing. A changed input,
// through an embedded CommandAuthConfig setter or a Kerberos setter, builds a
// new client, and the replaced password client is destroyed: it can no
// longer authenticate and never logs in again. A wrong password fails on
// every call with one AS exchange each, and is not cached.
func TestKerberosGetHttpClient_ConfigChangeRebuilds(t *testing.T) {
	isolateKerberosTestEnv(t)
	serviceKT := newServiceKeytab(t)
	kdc := startServingFakeKDC(t, cacheTestPassword, serviceKT)
	srv, _ := spnegoCommandServer(t, serviceKT)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("failed to parse test server URL: %v", err)
	}
	endpoint := srv.URL + "/KeyfactorAPI/Certificates"
	cfg := cacheTestConfig(t, kdc.addr, u.Host)

	old, err := cfg.GetHttpClient()
	if err != nil {
		t.Fatalf("GetHttpClient() failed: %v", err)
	}
	if status, err := getStatus(old, endpoint); err != nil || status != http.StatusOK {
		t.Fatalf("request through the first client: status %d, err %v; want 200", status, err)
	}

	// The same value written straight to the field: still the cached client.
	cfg.Password = cacheTestPassword
	same, err := cfg.GetHttpClient()
	if err != nil {
		t.Fatalf("GetHttpClient() after an unchanged write failed: %v", err)
	}
	if same.Transport != old.Transport {
		t.Errorf("writing an unchanged value rebuilt the client")
	}
	if n := kdc.asReqCount(); n != 1 {
		t.Fatalf("AS exchanges = %d, want 1 before any config change", n)
	}

	// A changed input, through a setter of the embedded CommandAuthConfig.
	cfg.WithClientTimeout(cfg.HttpClientTimeout + 1)
	rebuilt, err := cfg.GetHttpClient()
	if err != nil {
		t.Fatalf("GetHttpClient() after WithClientTimeout() failed: %v", err)
	}
	if rebuilt.Transport == old.Transport {
		t.Fatalf("WithClientTimeout() did not rebuild the client")
	}
	if n := kdc.asReqCount(); n != 2 {
		t.Fatalf("AS exchanges = %d after the rebuild, want 2", n)
	}
	if status, err := getStatus(rebuilt, endpoint); err != nil || status != http.StatusOK {
		t.Fatalf("request through the rebuilt client: status %d, err %v; want 200", status, err)
	}

	// The replaced client was destroyed: it fails without contacting the KDC.
	asBefore := kdc.asReqCount()
	if _, err := getStatus(old, endpoint); err == nil || !strings.Contains(err.Error(), "failed to set SPNEGO header") {
		t.Errorf("request through the replaced client: err = %v, want a SPNEGO error", err)
	}
	if n := kdc.asReqCount(); n != asBefore {
		t.Errorf("the replaced client logged in to the KDC again (%d AS exchanges, want %d)", n, asBefore)
	}

	// A wrong password: every call is one failed login and nothing is cached.
	cfg.WithPassword("not-the-password")
	for i := 0; i < 2; i++ {
		if _, err := cfg.GetHttpClient(); err == nil || !strings.Contains(err.Error(), "failed to login to Kerberos") {
			t.Fatalf("GetHttpClient() %d with a wrong password: err = %v, want a Kerberos login error", i, err)
		}
	}
	if n := kdc.asReqCount(); n != asBefore+2 {
		t.Errorf("two calls with a wrong password made %d AS exchanges, want 2", n-asBefore)
	}
	if _, err := getStatus(rebuilt, endpoint); err == nil {
		t.Errorf("the client replaced by the password change still authenticates; it should have been destroyed")
	}

	cfg.WithPassword(cacheTestPassword)
	fixed, err := cfg.GetHttpClient()
	if err != nil {
		t.Fatalf("GetHttpClient() with the right password again failed: %v", err)
	}
	if status, err := getStatus(fixed, endpoint); err != nil || status != http.StatusOK {
		t.Fatalf("request after restoring the password: status %d, err %v; want 200", status, err)
	}
	if n := kdc.asReqCount(); n != asBefore+3 {
		t.Errorf("AS exchanges = %d, want %d", n, asBefore+3)
	}
}

// TestKerberosGetHttpClient_CCacheReusedUntilFileChanges checks ccache mode.
// The ccache is loaded once and reused, with no KDC contact. A ccache file
// that changes on disk, as kinit does, is loaded again on the next call, as it
// was before caching. The client built from the old file keeps working.
func TestKerberosGetHttpClient_CCacheReusedUntilFileChanges(t *testing.T) {
	isolateKerberosTestEnv(t)
	serviceKT := newServiceKeytab(t)
	kdc := startFakeKDC(t)
	srv, authed := spnegoCommandServer(t, serviceKT)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("failed to parse test server URL: %v", err)
	}
	endpoint := srv.URL + "/KeyfactorAPI/Certificates"

	ccachePath := filepath.Join(t.TempDir(), "krb5cc_test")
	writeTestCCacheFile(t, ccachePath, serviceKT)
	cfg := auth_providers.NewKerberosAuthenticatorBuilder().
		WithCCachePath(ccachePath).
		WithConfigPath(writeFakeKrb5Conf(t, kdc.addr)).
		WithSPN(cacheTestSPN)
	cfg.WithCommandHostName(u.Host).WithSkipVerify(true)

	first, err := cfg.GetHttpClient()
	if err != nil {
		t.Fatalf("GetHttpClient() from ccache failed: %v", err)
	}
	second, err := cfg.GetHttpClient()
	if err != nil {
		t.Fatalf("second GetHttpClient() from ccache failed: %v", err)
	}
	if second.Transport != first.Transport {
		t.Fatalf("the ccache client was not reused")
	}
	if status, err := getStatus(first, endpoint); err != nil || status != http.StatusOK {
		t.Fatalf("request through the ccache client: status %d, err %v; want 200", status, err)
	}

	// Replace the ccache with new tickets and move its mtime, as kinit would.
	writeTestCCacheFile(t, ccachePath, serviceKT)
	later := time.Now().Add(time.Minute)
	if err := os.Chtimes(ccachePath, later, later); err != nil {
		t.Fatalf("failed to change the ccache mtime: %v", err)
	}
	reloaded, err := cfg.GetHttpClient()
	if err != nil {
		t.Fatalf("GetHttpClient() after the ccache changed failed: %v", err)
	}
	if reloaded.Transport == first.Transport {
		t.Fatalf("a ccache that changed on disk was not loaded again")
	}
	for name, c := range map[string]*http.Client{"reloaded": reloaded, "previous": first} {
		if status, err := getStatus(c, endpoint); err != nil || status != http.StatusOK {
			t.Errorf("request through the %s ccache client: status %d, err %v; want 200", name, status, err)
		}
	}

	if n := authed.Load(); n != 3 {
		t.Errorf("Command server saw %d SPNEGO-authenticated requests, want 3", n)
	}
	if n := kdc.conns.Load(); n != 0 {
		t.Errorf("ccache mode made %d KDC connections, want 0", n)
	}
}

// writeTestCCacheFile writes an MIT credential cache (file format version 4,
// as parsed by gokrb5's credentials.CCache.Unmarshal) to path, for
// cacheTestUser. It holds a TGT (under a throwaway krbtgt key that nothing
// verifies, since the KDC is never contacted) and a service ticket for
// cacheTestSPN under serviceKT. gokrb5 has no ccache writer, so this writes
// the documented layout:
// https://web.mit.edu/kerberos/krb5-latest/doc/formats/ccache_file_format.html
func writeTestCCacheFile(t *testing.T, path string, serviceKT *keytab.Keytab) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	start, end := now.Add(-time.Minute), now.Add(time.Hour)
	client := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, cacheTestUser)

	krbtgt := "krbtgt/" + fakeKrbRealm
	krbtgtKT := keytab.New()
	if err := krbtgtKT.AddEntry(krbtgt, fakeKrbRealm, "test-only-krbtgt-key", now, 1, etypeID.AES256_CTS_HMAC_SHA1_96); err != nil {
		t.Fatalf("failed to add krbtgt keytab entry: %v", err)
	}
	type entry struct {
		ticket messages.Ticket
		key    types.EncryptionKey
	}
	var entries []entry
	for _, e := range []struct {
		sname string
		kt    *keytab.Keytab
	}{{krbtgt, krbtgtKT}, {cacheTestSPN, serviceKT}} {
		tkt, key, err := messages.NewTicket(
			client, fakeKrbRealm,
			types.NewPrincipalName(nametype.KRB_NT_SRV_INST, e.sname), fakeKrbRealm,
			types.NewKrbFlags(), e.kt, etypeID.AES256_CTS_HMAC_SHA1_96, 1,
			start, start, end, end,
		)
		if err != nil {
			t.Fatalf("failed to issue test ticket for %s: %v", e.sname, err)
		}
		entries = append(entries, entry{tkt, key})
	}

	var b bytes.Buffer
	be := binary.BigEndian
	w16 := func(v uint16) { _ = binary.Write(&b, be, v) }
	w32 := func(v uint32) { _ = binary.Write(&b, be, v) }
	wData := func(d []byte) {
		w32(uint32(len(d)))
		b.Write(d)
	}
	wPrincipal := func(p types.PrincipalName, realm string) {
		w32(uint32(p.NameType))
		w32(uint32(len(p.NameString)))
		wData([]byte(realm))
		for _, c := range p.NameString {
			wData([]byte(c))
		}
	}

	b.Write([]byte{5, 4}) // file format version 0x0504
	w16(0)                // header length: no header fields
	wPrincipal(client, fakeKrbRealm)
	for _, e := range entries {
		tb, err := e.ticket.Marshal()
		if err != nil {
			t.Fatalf("failed to marshal ticket for %s: %v", e.ticket.SName.PrincipalNameString(), err)
		}
		wPrincipal(client, fakeKrbRealm)
		wPrincipal(e.ticket.SName, e.ticket.Realm)
		w16(uint16(e.key.KeyType))
		wData(e.key.KeyValue)
		w32(uint32(start.Unix())) // authtime
		w32(uint32(start.Unix())) // starttime
		w32(uint32(end.Unix()))   // endtime
		w32(uint32(end.Unix()))   // renew_till
		b.WriteByte(0)            // is_skey
		w32(0)                    // ticket flags
		w32(0)                    // address count
		w32(0)                    // authdata count
		wData(tb)                 // ticket
		wData(nil)                // second ticket
	}

	if err := os.WriteFile(path, b.Bytes(), 0o600); err != nil {
		t.Fatalf("failed to write ccache: %v", err)
	}
}
