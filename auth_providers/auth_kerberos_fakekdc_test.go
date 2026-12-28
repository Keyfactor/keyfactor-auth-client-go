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
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Keyfactor/keyfactor-auth-client-go/auth_providers"
	"github.com/jcmturner/gokrb5/v8/iana/patype"
	"github.com/jcmturner/gokrb5/v8/messages"
)

// Offline Kerberos test helpers. Nothing here talks to a real KDC: the KDC is
// a localhost TCP listener that the test runs, for a made-up realm, and every
// password and key is a throwaway value made up by the test.

const fakeKrbRealm = "TEST.GOKRB5"

// isolateKerberosTestEnv removes every environment variable that
// CommandAuthConfigKerberos.ValidateAuthConfig() (and the embedded
// CommandAuthConfig) falls back to, and points the Command config file at a
// path that does not exist. A developer's shell or
// ~/.keyfactor/command_config.json then can't fill in or override test values.
// t.Setenv restores the original values when the test ends.
func isolateKerberosTestEnv(t *testing.T) {
	t.Helper()
	for _, name := range []string{
		auth_providers.EnvKeyfactorHostName,
		auth_providers.EnvKeyfactorPort,
		auth_providers.EnvKeyfactorAPIPath,
		auth_providers.EnvKeyfactorClientTimeout,
		auth_providers.EnvKeyfactorCACert,
		auth_providers.EnvKeyfactorSkipVerify,
		auth_providers.EnvKeyfactorAuthProfile,
		auth_providers.EnvKeyfactorKrbUsername,
		auth_providers.EnvKeyfactorKrbPassword,
		auth_providers.EnvKeyfactorKrbRealm,
		auth_providers.EnvKeyfactorKrbKeytab,
		auth_providers.EnvKeyfactorKrbConfig,
		auth_providers.EnvKeyfactorKrbCCache,
		auth_providers.EnvKeyfactorKrbSPN,
		auth_providers.EnvKeyfactorKrbDisablePAFXFast,
	} {
		t.Setenv(name, "")
		if err := os.Unsetenv(name); err != nil {
			t.Fatalf("failed to unset %s: %v", name, err)
		}
	}
	t.Setenv(auth_providers.EnvKeyfactorConfigFile, filepath.Join(t.TempDir(), "no-command-config.json"))
}

// writeFakeKrb5Conf writes a krb5.conf whose only KDC for fakeKrbRealm is
// kdcAddr. DNS lookups are off and TCP is forced (udp_preference_limit = 1),
// so every KDC exchange is one TCP connection to kdcAddr and nothing else.
func writeFakeKrb5Conf(t *testing.T, kdcAddr string) string {
	t.Helper()
	conf := fmt.Sprintf(`[libdefaults]
  default_realm = %[1]s
  dns_lookup_kdc = false
  dns_lookup_realm = false
  udp_preference_limit = 1

[realms]
  %[1]s = {
    kdc = %[2]s
  }
`, fakeKrbRealm, kdcAddr)
	p := filepath.Join(t.TempDir(), "krb5.conf")
	if err := os.WriteFile(p, []byte(conf), 0o600); err != nil {
		t.Fatalf("failed to write krb5.conf: %v", err)
	}
	return p
}

// fakeKDC is a localhost Kerberos KDC for tests. It speaks the RFC 4120 TCP
// framing (a 4-byte big-endian length, then the message), counts every
// connection and records every AS-REQ it reads. It never answers, so a client
// that reaches it sees the connection close and its login fails.
type fakeKDC struct {
	addr  string
	conns atomic.Int32

	mu     sync.Mutex
	asReqs []messages.ASReq
}

// startFakeKDC starts a fakeKDC and stops it when the test ends.
func startFakeKDC(t *testing.T) *fakeKDC {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen for the fake KDC: %v", err)
	}
	k := &fakeKDC{addr: l.Addr().String()}
	var handlers sync.WaitGroup
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, aErr := l.Accept()
			if aErr != nil {
				return
			}
			k.conns.Add(1)
			handlers.Add(1)
			go func() {
				defer handlers.Done()
				k.handle(conn)
			}()
		}
	}()
	t.Cleanup(func() {
		_ = l.Close()
		<-done
		handlers.Wait()
	})
	return k
}

// handle reads one KDC request from conn, records it if it is an AS-REQ, and
// closes the connection without a reply.
func (k *fakeKDC) handle(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	var size [4]byte
	if _, err := io.ReadFull(conn, size[:]); err != nil {
		return
	}
	n := binary.BigEndian.Uint32(size[:])
	if n == 0 || n > 1<<20 {
		return
	}
	msg := make([]byte, n)
	if _, err := io.ReadFull(conn, msg); err != nil {
		return
	}
	var asReq messages.ASReq
	if err := asReq.Unmarshal(msg); err == nil {
		k.mu.Lock()
		k.asReqs = append(k.asReqs, asReq)
		k.mu.Unlock()
	}
}

// recordedASReqs returns a copy of the AS-REQs the KDC has read so far.
func (k *fakeKDC) recordedASReqs() []messages.ASReq {
	k.mu.Lock()
	defer k.mu.Unlock()
	return append([]messages.ASReq(nil), k.asReqs...)
}

// asReqRequestsFAST reports whether an AS-REQ carries the PA-REQ-ENC-PA-REP
// pre-auth entry. gokrb5 adds it to every AS-REQ unless PA-FX-FAST is
// disabled, so it shows on the wire whether DisablePAFXFast reached the
// gokrb5 client.
func asReqRequestsFAST(req messages.ASReq) bool {
	return req.PAData.Contains(patype.PA_REQ_ENC_PA_REP)
}
