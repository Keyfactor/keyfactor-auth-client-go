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
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Keyfactor/keyfactor-auth-client-go/auth_providers"
	"gopkg.in/yaml.v2"
)

// These tests cover DisablePAFXFast travelling through Server:
// CommandAuthConfigKerberos.GetServerConfig() -> JSON/YAML/config file ->
// Server.GetKerberosClientConfig() -> the gokrb5 client's AS-REQ. They run
// offline against a localhost fake KDC.

// pafxfastTestServer returns a password-mode Kerberos Server whose krb5.conf
// points at kdcAddr.
func pafxfastTestServer(t *testing.T, kdcAddr string, disable bool) *auth_providers.Server {
	t.Helper()
	return &auth_providers.Server{
		Host:                    "command.example.test",
		APIPath:                 "KeyfactorAPI",
		Username:                "alice",
		Password:                "test-only-password",
		KerberosRealm:           fakeKrbRealm,
		KerberosConfig:          writeFakeKrb5Conf(t, kdcAddr),
		KerberosDisablePAFXFast: disable,
	}
}

// TestKerberosGetServerConfig_CarriesDisablePAFXFast checks both values of
// DisablePAFXFast survive GetServerConfig(), JSON and YAML, and
// GetKerberosClientConfig(). The setting used to be dropped by
// GetServerConfig(), so a config rebuilt from Server lost it.
func TestKerberosGetServerConfig_CarriesDisablePAFXFast(t *testing.T) {
	for _, disable := range []bool{true, false} {
		t.Run(fmt.Sprintf("disable=%t", disable), func(t *testing.T) {
			isolateKerberosTestEnv(t)
			kdc := startFakeKDC(t)

			cfg := auth_providers.NewKerberosAuthenticatorBuilder().
				WithUsername("alice").
				WithPassword("test-only-password").
				WithRealm(fakeKrbRealm).
				WithConfigPath(writeFakeKrb5Conf(t, kdc.addr)).
				WithDisablePAFXFast(disable)
			cfg.WithCommandHostName("command.example.test")

			server := cfg.GetServerConfig()
			if server.KerberosDisablePAFXFast != disable {
				t.Fatalf("GetServerConfig().KerberosDisablePAFXFast = %t, want %t", server.KerberosDisablePAFXFast, disable)
			}

			other := *server
			other.KerberosDisablePAFXFast = !disable
			if server.Compare(&other) {
				t.Errorf("Server.Compare() treats servers that differ only in KerberosDisablePAFXFast as equal")
			}

			jb, err := json.Marshal(server)
			if err != nil {
				t.Fatalf("failed to marshal Server to JSON: %v", err)
			}
			if got := strings.Contains(string(jb), `"kerberos_disable_pafxfast":true`); got != disable {
				t.Errorf("JSON %s: has kerberos_disable_pafxfast=true is %t, want %t", jb, got, disable)
			}
			var fromJSON auth_providers.Server
			if err := json.Unmarshal(jb, &fromJSON); err != nil {
				t.Fatalf("failed to unmarshal Server from JSON: %v", err)
			}

			yb, err := yaml.Marshal(server)
			if err != nil {
				t.Fatalf("failed to marshal Server to YAML: %v", err)
			}
			if got := strings.Contains(string(yb), "kerberos_disable_pafxfast: true"); got != disable {
				t.Errorf("YAML %q: has kerberos_disable_pafxfast: true is %t, want %t", yb, got, disable)
			}
			var fromYAML auth_providers.Server
			if err := yaml.Unmarshal(yb, &fromYAML); err != nil {
				t.Fatalf("failed to unmarshal Server from YAML: %v", err)
			}

			for name, s := range map[string]*auth_providers.Server{"JSON": &fromJSON, "YAML": &fromYAML} {
				if s.KerberosDisablePAFXFast != disable {
					t.Errorf("%s round trip: KerberosDisablePAFXFast = %t, want %t", name, s.KerberosDisablePAFXFast, disable)
				}
				back, err := s.GetKerberosClientConfig()
				if err != nil {
					t.Fatalf("%s round trip: GetKerberosClientConfig() failed: %v", name, err)
				}
				if back.DisablePAFXFast != disable {
					t.Errorf("%s round trip: DisablePAFXFast = %t, want %t", name, back.DisablePAFXFast, disable)
				}
				if back.GetServerConfig().KerberosDisablePAFXFast != disable {
					t.Errorf("%s round trip: second GetServerConfig() lost KerberosDisablePAFXFast=%t", name, disable)
				}
			}

			if n := kdc.conns.Load(); n != 0 {
				t.Errorf("fake KDC got %d connections, want 0: nothing here should log in", n)
			}
		})
	}
}

// TestServerGetKerberosClientConfig_AppliesDisablePAFXFastWithoutLogin checks
// that GetKerberosClientConfig() sets DisablePAFXFast and does not contact
// the KDC, and that the setting reaches gokrb5: the AS-REQ of the first real
// login carries PA-REQ-ENC-PA-REP only when PA-FX-FAST is enabled.
//
// GetKerberosClientConfig() used to call Build() in its builder chain, which
// logged in to the KDC and threw the error away.
func TestServerGetKerberosClientConfig_AppliesDisablePAFXFastWithoutLogin(t *testing.T) {
	for _, disable := range []bool{true, false} {
		t.Run(fmt.Sprintf("disable=%t", disable), func(t *testing.T) {
			isolateKerberosTestEnv(t)
			kdc := startFakeKDC(t)

			cfg, err := pafxfastTestServer(t, kdc.addr, disable).GetKerberosClientConfig()
			if err != nil {
				t.Fatalf("GetKerberosClientConfig() failed: %v", err)
			}
			if cfg.DisablePAFXFast != disable {
				t.Errorf("DisablePAFXFast = %t, want %t", cfg.DisablePAFXFast, disable)
			}
			if cfg.HttpClient != nil {
				t.Errorf("GetKerberosClientConfig() built an http client; it must not log in")
			}
			if n := kdc.conns.Load(); n != 0 {
				t.Fatalf("GetKerberosClientConfig() made %d KDC connections, want 0", n)
			}

			// The first GetHttpClient() logs in. The fake KDC never answers, so
			// the login fails, but the KDC has read the AS-REQ by then.
			_, err = cfg.GetHttpClient()
			if err == nil || !strings.Contains(err.Error(), "failed to login to Kerberos") {
				t.Fatalf("GetHttpClient() error = %v, want a Kerberos login error from the silent fake KDC", err)
			}
			reqs := kdc.recordedASReqs()
			if len(reqs) == 0 {
				t.Fatalf("fake KDC read no AS-REQ")
			}
			for i, req := range reqs {
				if got := asReqRequestsFAST(req); got != !disable {
					t.Errorf("AS-REQ %d carries PA-REQ-ENC-PA-REP = %t, want %t (DisablePAFXFast=%t)", i, got, !disable, disable)
				}
			}
		})
	}
}

// TestKerberosDisablePAFXFast_EnvVarFallback checks that
// KEYFACTOR_AUTH_KRB_DISABLE_PAFXFAST still applies when the Server leaves
// KerberosDisablePAFXFast false, with the same rules as before: only "true"
// and "1" disable PA-FX-FAST, and an explicit true is never overridden.
func TestKerberosDisablePAFXFast_EnvVarFallback(t *testing.T) {
	tests := []struct {
		name     string
		env      *string
		explicit bool
		want     bool
	}{
		{name: "env true", env: strPtr("true"), want: true},
		{name: "env 1", env: strPtr("1"), want: true},
		{name: "env false", env: strPtr("false"), want: false},
		{name: "env yes is not true", env: strPtr("yes"), want: false},
		{name: "env unset", env: nil, want: false},
		{name: "explicit true wins over env false", env: strPtr("false"), explicit: true, want: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			isolateKerberosTestEnv(t)
			if tc.env != nil {
				t.Setenv(auth_providers.EnvKeyfactorKrbDisablePAFXFast, *tc.env)
			}
			kdc := startFakeKDC(t)

			cfg, err := pafxfastTestServer(t, kdc.addr, tc.explicit).GetKerberosClientConfig()
			if err != nil {
				t.Fatalf("GetKerberosClientConfig() failed: %v", err)
			}
			if cfg.DisablePAFXFast != tc.want {
				t.Errorf("DisablePAFXFast = %t, want %t", cfg.DisablePAFXFast, tc.want)
			}
			if n := kdc.conns.Load(); n != 0 {
				t.Errorf("GetKerberosClientConfig() made %d KDC connections, want 0", n)
			}
		})
	}
}

// TestKerberosDisablePAFXFast_ConfigFileFallback checks that a
// kerberos_disable_pafxfast written to a Command config file by
// GetServerConfig() is applied when that file is loaded, and that the env var
// still takes precedence over the file.
func TestKerberosDisablePAFXFast_ConfigFileFallback(t *testing.T) {
	tests := []struct {
		name string
		file bool
		env  *string
		want bool
	}{
		{name: "file true", file: true, want: true},
		{name: "file false", file: false, want: false},
		{name: "env false beats file true", file: true, env: strPtr("false"), want: false},
		{name: "env true beats file false", file: false, env: strPtr("true"), want: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			isolateKerberosTestEnv(t)
			kdc := startFakeKDC(t)

			src := auth_providers.NewKerberosAuthenticatorBuilder().
				WithUsername("alice").
				WithPassword("test-only-password").
				WithRealm(fakeKrbRealm).
				WithConfigPath(writeFakeKrb5Conf(t, kdc.addr)).
				WithDisablePAFXFast(tc.file)
			src.WithCommandHostName("command.example.test")
			fileCfg := auth_providers.NewConfig()
			fileCfg.Servers[auth_providers.DefaultConfigProfile] = *src.GetServerConfig()
			path := filepath.Join(t.TempDir(), "command_config.json")
			if err := auth_providers.WriteConfigToJSON(path, fileCfg); err != nil {
				t.Fatalf("failed to write config file: %v", err)
			}

			if tc.env != nil {
				t.Setenv(auth_providers.EnvKeyfactorKrbDisablePAFXFast, *tc.env)
			}
			cfg := &auth_providers.CommandAuthConfigKerberos{}
			cfg.WithConfigFile(path)
			if err := cfg.ValidateAuthConfig(); err != nil {
				t.Fatalf("ValidateAuthConfig() with config file failed: %v", err)
			}
			if cfg.DisablePAFXFast != tc.want {
				t.Errorf("DisablePAFXFast = %t, want %t", cfg.DisablePAFXFast, tc.want)
			}
			if n := kdc.conns.Load(); n != 0 {
				t.Errorf("ValidateAuthConfig() made %d KDC connections, want 0", n)
			}
		})
	}
}

func strPtr(s string) *string { return &s }
