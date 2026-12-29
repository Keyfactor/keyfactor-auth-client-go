# v1.7.1
## Fixes
- `kerberos`: `Server` has a new `KerberosDisablePAFXFast` field (`kerberos_disable_pafxfast`). `CommandAuthConfigKerberos.GetServerConfig()` sets it and `Server.GetKerberosClientConfig()` applies it, so `DisablePAFXFast` is no longer lost when a config is rebuilt from a `Server`. It is also read from the Command config file, after the `KEYFACTOR_AUTH_KRB_DISABLE_PAFXFAST` env var.
- `kerberos`: `Server.GetKerberosClientConfig()` no longer logs in to the KDC and discards the error. It only maps and validates the config; the login happens on the first `GetHttpClient()`, `Build()` or `Authenticate()` call.
- `kerberos`: `CommandAuthConfigKerberos.GetHttpClient()` no longer builds a new gokrb5 client and logs in to the KDC on every call. The first successful call logs in once. Later calls, `Build()` and `Authenticate()` reuse that client and its transport, and gokrb5 renews the TGT. Each call still returns its own `*http.Client`. It is safe for concurrent use, and a failed login is not cached. The client is built again when a Kerberos, TLS or timeout setting changes, or, in ccache mode, when the ccache file changes on disk. Before this, every API request cost a KDC login and left a TGT renewal goroutine behind, and after a password change every request was a failed pre-authentication, which risks an AD account lockout.

# v1.5.1
## Features
- Add support for external token source in OAuth2 client config.

# v1.5.0
## Features
- Add support for Kerberos authentication 

# v1.3.1
## Fixes
- Reuse OAuth2 token source to prevent unnecessary token fetches for each request.

# v1.3.0

## Features
- Add support for fetching an oauth2 token using the `client_credentials` grant type without connecting to Keyfactor Command.
- Add placeholders for omitted `Authorization` header in the `curl` command string output in trace logging.

## Bug Fixes
- Log `curl` command string at `trace` level after request is sent to include any transport mutations.

## Chores
- Bump Go version to `1.24`.

# v1.2.0

## Features
- Add logging of the authentication test request as a `curl` string. ([7be00ce](https://github.com/Keyfactor/keyfactor-auth-client-go/commit/7be00ce82b6dd7880449e6585590ec702992a388))

## Bug fixes
- Ensure `CommandAPIPath` is always trimmed of any leading or trailing `/`. ([45023c9](https://github.com/Keyfactor/keyfactor-auth-client-go/commit/45023c94e9be0ae9b307f38af972bbc0b40998d4))
- `oauth` set `DefaultScopes` to empty slice of string rather than `openid`. ([b35d18a](https://github.com/Keyfactor/keyfactor-auth-client-go/commit/b35d18a19430692e65e98623fbfd7300f449bec8))

## Chores
- Bump Go version to `1.23`. ([9e62e2a](https://github.com/Keyfactor/keyfactor-auth-client-go/commit/9e62e2ab3a5c8ea0883df5a5902eaa91f2776f23))

# v1.1.1

## Bug fixes
- `oauth2` client now correctly sets the `scopes` and `audience` fields when invoked with explicit values.
- `core` when passing a string for CA certificate check if `.TLSClientConfig.RootCAs` is nil and create a new `CertPool` if it is.

## Chores
- Update `stretchr/testify` to `v1.10.0`  
- Update `AzureAD/microsoft-authentication-library-for-go` to `v1.3.2`  
- Update `x/crypto` to `v0.30.0`  
- Update `x/net` to `v0.32.0`  
- Update `x/sys` to `v0.28.0`  
- Update `x/text` to `v0.21.0`

# v1.1.0

## Features
- Support for sourcing client config files from Azure Key Vault

# v1.0.0

## Features
- Support for `BasicAuth` client config
- Support for `OAuth2` client config
- Support for Keyfactor client config file with `BasicAuth` and `OAuth2` client config(s)