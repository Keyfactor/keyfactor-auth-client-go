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
	"github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/iana/etypeID"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	"github.com/jcmturner/gokrb5/v8/iana/msgtype"
	"github.com/jcmturner/gokrb5/v8/iana/patype"
	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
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
// connection and records every AS-REQ and TGS-REQ it reads.
//
// A KDC from startFakeKDC never answers, so a client that reaches it sees the
// connection close and its login fails. A KDC from startServingFakeKDC issues
// real tickets (see fakeKDCRealm), except for the first dropAS AS-REQs.
type fakeKDC struct {
	addr  string
	conns atomic.Int32

	// realm is nil for a KDC that never answers. Set before the KDC starts.
	realm *fakeKDCRealm
	// dropAS is the number of AS-REQs still to be left unanswered.
	dropAS atomic.Int32

	mu        sync.Mutex
	asReqs    []messages.ASReq
	tgsReqs   []messages.TGSReq
	replyErrs []error
}

// fakeKDCRealm holds the secrets the serving fake KDC issues tickets with.
type fakeKDCRealm struct {
	// clientPassword is the password of every client principal. The AS-REP is
	// encrypted with the key derived from it (default salt), so a client with
	// another password or keytab key can't decrypt it and its login fails.
	clientPassword string
	// krbtgtKT holds the key of krbtgt/fakeKrbRealm.
	krbtgtKT *keytab.Keytab
	// serviceKT holds the keys of the service principals tickets are issued
	// for. The fake Command server verifies SPNEGO tokens with it.
	serviceKT *keytab.Keytab
}

// startFakeKDC starts a fakeKDC that never answers and stops it when the test
// ends.
func startFakeKDC(t *testing.T) *fakeKDC {
	t.Helper()
	return runFakeKDC(t, nil)
}

// startServingFakeKDC starts a fakeKDC that issues tickets for clients with
// clientPassword (or the matching keytab key), and for the service
// principals in serviceKT. It stops when the test ends.
func startServingFakeKDC(t *testing.T, clientPassword string, serviceKT *keytab.Keytab) *fakeKDC {
	t.Helper()
	krbtgtKT := keytab.New()
	if err := krbtgtKT.AddEntry(
		"krbtgt/"+fakeKrbRealm, fakeKrbRealm, "test-only-krbtgt-key", time.Now(), 1, etypeID.AES256_CTS_HMAC_SHA1_96,
	); err != nil {
		t.Fatalf("failed to add krbtgt keytab entry: %v", err)
	}
	return runFakeKDC(t, &fakeKDCRealm{
		clientPassword: clientPassword,
		krbtgtKT:       krbtgtKT,
		serviceKT:      serviceKT,
	})
}

func runFakeKDC(t *testing.T, realm *fakeKDCRealm) *fakeKDC {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen for the fake KDC: %v", err)
	}
	k := &fakeKDC{addr: l.Addr().String(), realm: realm}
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
		for _, rErr := range k.recordedReplyErrs() {
			t.Errorf("fake KDC failed to build a reply: %v", rErr)
		}
	})
	return k
}

// handle reads one KDC request from conn and records it if it is an AS-REQ
// or a TGS-REQ. A serving KDC then writes the reply; otherwise the connection
// is closed without one.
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
		if k.realm == nil || k.takeDrop() {
			return
		}
		rep, rErr := k.realm.asRep(asReq)
		k.reply(conn, rep, rErr)
		return
	}
	var tgsReq messages.TGSReq
	if err := tgsReq.Unmarshal(msg); err == nil {
		k.mu.Lock()
		k.tgsReqs = append(k.tgsReqs, tgsReq)
		k.mu.Unlock()
		if k.realm == nil {
			return
		}
		rep, rErr := k.realm.tgsRep(tgsReq)
		k.reply(conn, rep, rErr)
	}
}

// takeDrop reports whether this AS-REQ is one to leave unanswered.
func (k *fakeKDC) takeDrop() bool {
	for {
		n := k.dropAS.Load()
		if n <= 0 {
			return false
		}
		if k.dropAS.CompareAndSwap(n, n-1) {
			return true
		}
	}
}

// reply writes one framed KDC reply. A reply that could not be built is
// recorded, reported when the test ends, and not sent.
func (k *fakeKDC) reply(conn net.Conn, b []byte, err error) {
	if err != nil {
		k.mu.Lock()
		k.replyErrs = append(k.replyErrs, err)
		k.mu.Unlock()
		return
	}
	out := make([]byte, 4, 4+len(b))
	binary.BigEndian.PutUint32(out, uint32(len(b)))
	_, _ = conn.Write(append(out, b...))
}

// asRep issues a TGT for the AS-REQ's client, the way a KDC that doesn't
// require pre-authentication does.
func (r *fakeKDCRealm) asRep(req messages.ASReq) ([]byte, error) {
	now := time.Now().UTC().Truncate(time.Second)
	end := now.Add(time.Hour)
	tgt, sessionKey, err := messages.NewTicket(
		req.ReqBody.CName, req.ReqBody.Realm,
		req.ReqBody.SName, req.ReqBody.Realm,
		types.NewKrbFlags(), r.krbtgtKT, etypeID.AES256_CTS_HMAC_SHA1_96, 1,
		now, now, end, end,
	)
	if err != nil {
		return nil, fmt.Errorf("AS-REP: failed to issue TGT: %w", err)
	}
	clientKey, _, err := crypto.GetKeyFromPassword(
		r.clientPassword, req.ReqBody.CName, req.ReqBody.Realm, etypeID.AES256_CTS_HMAC_SHA1_96, types.PADataSequence{},
	)
	if err != nil {
		return nil, fmt.Errorf("AS-REP: failed to derive client key: %w", err)
	}
	encPart, err := kdcRepEncPart(sessionKey, clientKey, keyusage.AS_REP_ENCPART, 1, req.ReqBody, now, end)
	if err != nil {
		return nil, fmt.Errorf("AS-REP: %w", err)
	}
	rep := messages.ASRep{KDCRepFields: messages.KDCRepFields{
		PVNO:    5,
		MsgType: msgtype.KRB_AS_REP,
		CRealm:  req.ReqBody.Realm,
		CName:   req.ReqBody.CName,
		Ticket:  tgt,
		EncPart: encPart,
	}}
	return rep.Marshal()
}

// tgsRep issues a service ticket for the TGS-REQ's service principal. It
// decrypts the TGT in the request's PA-TGS-REQ to get the session key the
// reply is encrypted with.
func (r *fakeKDCRealm) tgsRep(req messages.TGSReq) ([]byte, error) {
	var apReq messages.APReq
	found := false
	for _, pa := range req.PAData {
		if pa.PADataType == patype.PA_TGS_REQ {
			if err := apReq.Unmarshal(pa.PADataValue); err != nil {
				return nil, fmt.Errorf("TGS-REP: failed to unmarshal PA-TGS-REQ: %w", err)
			}
			found = true
		}
	}
	if !found {
		return nil, fmt.Errorf("TGS-REP: TGS-REQ has no PA-TGS-REQ")
	}
	if err := apReq.Ticket.DecryptEncPart(r.krbtgtKT, nil); err != nil {
		return nil, fmt.Errorf("TGS-REP: failed to decrypt TGT: %w", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	end := now.Add(time.Hour)
	svcTkt, svcKey, err := messages.NewTicket(
		req.ReqBody.CName, req.ReqBody.Realm,
		req.ReqBody.SName, req.ReqBody.Realm,
		types.NewKrbFlags(), r.serviceKT, etypeID.AES256_CTS_HMAC_SHA1_96, 1,
		now, now, end, end,
	)
	if err != nil {
		return nil, fmt.Errorf("TGS-REP: failed to issue service ticket for %s: %w", req.ReqBody.SName.PrincipalNameString(), err)
	}
	encPart, err := kdcRepEncPart(
		svcKey, apReq.Ticket.DecryptedEncPart.Key, keyusage.TGS_REP_ENCPART_SESSION_KEY, 0, req.ReqBody, now, end,
	)
	if err != nil {
		return nil, fmt.Errorf("TGS-REP: %w", err)
	}
	rep := messages.TGSRep{KDCRepFields: messages.KDCRepFields{
		PVNO:    5,
		MsgType: msgtype.KRB_TGS_REP,
		CRealm:  req.ReqBody.Realm,
		CName:   req.ReqBody.CName,
		Ticket:  svcTkt,
		EncPart: encPart,
	}}
	return rep.Marshal()
}

// kdcRepEncPart builds and encrypts the enc-part of an AS-REP or TGS-REP that
// hands the client ticketKey for the ticket requested in body.
func kdcRepEncPart(
	ticketKey, replyKey types.EncryptionKey,
	usage uint32, kvno int,
	body messages.KDCReqBody,
	start, end time.Time,
) (types.EncryptedData, error) {
	part := messages.EncKDCRepPart{
		Key:       ticketKey,
		LastReqs:  []messages.LastReq{{LRType: 0, LRValue: start}},
		Nonce:     body.Nonce,
		Flags:     types.NewKrbFlags(),
		AuthTime:  start,
		StartTime: start,
		EndTime:   end,
		RenewTill: end,
		SRealm:    body.Realm,
		SName:     body.SName,
	}
	b, err := part.Marshal()
	if err != nil {
		return types.EncryptedData{}, fmt.Errorf("failed to marshal enc-part: %w", err)
	}
	ed, err := crypto.GetEncryptedData(b, replyKey, usage, kvno)
	if err != nil {
		return types.EncryptedData{}, fmt.Errorf("failed to encrypt enc-part: %w", err)
	}
	return ed, nil
}

// asReqCount and tgsReqCount return how many AS-REQs and TGS-REQs the KDC
// has read so far.
func (k *fakeKDC) asReqCount() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return len(k.asReqs)
}

func (k *fakeKDC) tgsReqCount() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return len(k.tgsReqs)
}

func (k *fakeKDC) recordedReplyErrs() []error {
	k.mu.Lock()
	defer k.mu.Unlock()
	return append([]error(nil), k.replyErrs...)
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
