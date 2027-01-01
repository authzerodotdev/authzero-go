<a href="https://authzero.dev"><picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/authzerodotdev/authzerodotdev/main/logo-light.png"><img src="https://raw.githubusercontent.com/authzerodotdev/authzerodotdev/main/logo-dark.png" alt="AuthZero" width="228"></picture></a>

# AuthZero for Go

This library connects a Go program to [AuthZero](https://authzero.dev). Each part works alone. It uses only the standard library.

| Part | What it does |
| --- | --- |
| `NewVerifier` | Checks the access tokens your API receives, with scopes, DPoP and the metadata that MCP clients look for |
| `NewWebhooks` | Checks deliveries with a secret, a public key or the published keys of the endpoint |
| `NewService` | Gets access tokens for a service with a secret or a private key, and keeps them until shortly before they end |
| `NewDecisions` | Asks whether somebody may do something, with AuthZEN |
| `NewManagement` | Calls the management API and turns its problems into errors |
| `SignIn` | Signs a person in from a program on their own computer, and keeps the access until `End` takes it back |
| `Management.MCPServers` | Turns APIs into MCP servers and publishes their tools |

```sh
go get github.com/authzerodotdev/authzero-go
```

## Protect an API

```go
verifier, err := authzero.NewVerifier(authzero.VerifierConfig{
	Issuer:   "https://YOUR-APPLICATION.authzero.dev",
	Audience: "https://api.example.com",
	Scopes:   []string{"invoices:read"},
})
if err != nil {
	log.Fatal(err)
}
mux := http.NewServeMux()
mux.Handle(verifier.MetadataPath(), verifier.Metadata())
mux.Handle("/invoices", verifier.Protect("invoices:read")(invoices))
```

In the handler, `authzero.TokenFrom(r.Context())` gives the token: who calls, for which tenant, through which agents and until when.

The other parts are shown in the [documentation](https://developers.authzero.dev/sdks).

## Run a program without keys

```sh
go install github.com/authzerodotdev/authzero-go/cmd/authzero@latest
authzero run -- claude
```

The command signs you in, starts a program and gives it addresses on your own computer instead of keys. When the program ends, so does its access. [How it works](https://developers.authzero.dev/relay/run).

## What it checks

- The token has the type `at+jwt`, so an ID token is refused. It is signed with `ES256` or `RS256` by a key that the issuer publishes. `Algorithms` changes the list.
- The issuer and the audience are exactly the ones you named. The token has not ended. Clocks may differ by 30 seconds.
- A token that is bound to a key comes with a proof for this request, and the proof was not used before. `RequireDPoP` refuses all other tokens.
- A token that is not a JWT is sent to the introspection endpoint if you gave a `ClientID` and a `Credential`. Otherwise it is refused.

The address in a proof is compared with the origin of `Audience` and the path of the request. If a proxy in front of your API changes the path, proofs do not fit.

## Errors

`*authzero.Refusal` means that a token or a delivery is not good. Its `Code` is stable. `*authzero.Problem` is an answer of AuthZero with an error, with `Status`, `Code` and, after a `429`, `RetryAfter`. Every other error means that AuthZero could not be asked. No error contains a token or a secret.

A decision with an error is never a yes.

## More than one process

Used proofs and the IDs of webhooks are kept in memory. If your service runs more than once, implement `SeenStore` with something that all of them share, and set `Proofs` and `Seen`. `Add` has to check and remember in one step.

## Requirements

Go 1.26 or later. Addresses have to use HTTPS, except on your own computer.

Questions and security reports: [isroil@authzero.dev](mailto:isroil@authzero.dev). The license is [Apache 2.0](LICENSE).
