package mcpaudience

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
)

// challengeParams reads a WWW-Authenticate value the way a client has to: one
// Bearer challenge, with auth-params hanging off that scheme rather than off a
// comma that ended it. A header this cannot parse is one a client would read
// differently from the server that wrote it.
func challengeParams(t *testing.T, challenge string) map[string]string {
	t.Helper()

	rest, ok := strings.CutPrefix(challenge, "Bearer")
	if !ok {
		t.Fatalf("challenge = %q, want the Bearer scheme", challenge)
	}
	if rest != "" && !strings.HasPrefix(rest, " ") {
		t.Fatalf("challenge = %q: %q is stuck to the scheme rather than following it", challenge, rest)
	}

	params := make(map[string]string)
	for {
		rest = strings.TrimLeft(rest, " ")
		if rest == "" {
			return params
		}
		name, quoted, found := strings.Cut(rest, "=")
		if !found || name == "" || strings.ContainsAny(name, " ,\"") {
			t.Fatalf("challenge = %q: %q is not an auth-param", challenge, rest)
		}
		value, remainder := unquoteParam(t, challenge, quoted)
		if _, twice := params[name]; twice {
			t.Errorf("challenge = %q names %s twice", challenge, name)
		}
		params[name] = value

		rest = remainder
		if rest == "" {
			return params
		}
		if !strings.HasPrefix(rest, ",") {
			t.Fatalf("challenge = %q: %q follows a parameter with no comma between them", challenge, rest)
		}
		rest = rest[1:]
	}
}

// unquoteParam takes one quoted-string value off the front of raw and hands
// back what follows it. Everything this package puts in a challenge is quoted,
// because a bare value ends at the first space and every description has one.
func unquoteParam(t *testing.T, challenge, raw string) (string, string) {
	t.Helper()

	if !strings.HasPrefix(raw, `"`) {
		t.Fatalf("challenge = %q: %q is not quoted, so a space in it would end the parameter", challenge, raw)
	}
	var value strings.Builder
	escaped := false
	for i := 1; i < len(raw); i++ {
		c := raw[i]
		switch {
		case escaped:
			value.WriteByte(c)
			escaped = false
		case c == '\\':
			escaped = true
		case c == '"':
			return value.String(), raw[i+1:]
		default:
			value.WriteByte(c)
		}
	}
	t.Fatalf("challenge = %q: %q never closes its quote", challenge, raw)
	return "", ""
}

// Every refusal that carries a challenge has to carry one a client can read:
// the scheme, then parameters attached to it. The grammar is the part that is
// easy to get wrong without noticing, because a header that detaches its
// parameters still looks right in a log line.
func TestEveryRefusalHangsItsParametersOffTheBearerScheme(t *testing.T) {
	scoped := Claims{Subject: "user-1", Scope: "files:read", Active: true}
	metadata := resource + MetadataPath

	type refusal struct {
		guard         *Guard
		handler       http.Handler
		path          string
		authorization string
		status        int
		want          map[string]string
		describes     string
		absent        []string
	}

	cases := map[string]refusal{
		"no token": {
			guard:  guard(stubVerifier{err: ErrNoToken}),
			status: http.StatusUnauthorized,
			want:   map[string]string{"resource_metadata": metadata},
			absent: []string{"error", "scope"},
		},
		"no token, and scopes to ask for": {
			guard:  guard(stubVerifier{err: ErrNoToken}, "files:read", "files:delete"),
			status: http.StatusUnauthorized,
			want:   map[string]string{"resource_metadata": metadata, "scope": "files:read files:delete"},
			absent: []string{"error"},
		},
		"a header that carries no bearer token": {
			guard:         guard(stubVerifier{claims: scoped}),
			authorization: "Basic abc",
			status:        http.StatusUnauthorized,
			want:          map[string]string{"error": "invalid_token", "resource_metadata": metadata},
			describes:     "Authorization: Bearer",
		},
		"a token that does not verify": {
			guard:         guard(stubVerifier{err: fmt.Errorf("%w: expected three segments", ErrMalformedToken)}),
			authorization: "Bearer abc",
			status:        http.StatusUnauthorized,
			want:          map[string]string{"error": "invalid_token", "resource_metadata": metadata},
			describes:     "three segments",
		},
		"a token that has expired": {
			guard:         guard(stubVerifier{err: ErrExpired}),
			authorization: "Bearer abc",
			status:        http.StatusUnauthorized,
			want:          map[string]string{"error": "invalid_token", "resource_metadata": metadata},
			describes:     "expired",
		},
		"a scope the whole server requires": {
			guard:         guard(stubVerifier{claims: scoped}, "files:delete"),
			authorization: "Bearer abc",
			status:        http.StatusForbidden,
			want: map[string]string{
				"error":             "insufficient_scope",
				"scope":             "files:delete",
				"resource_metadata": metadata,
			},
			describes: "files:delete",
		},
		"a scope one tool requires": {
			guard:         guard(stubVerifier{claims: scoped}),
			handler:       Require(okHandler(), "files:delete"),
			path:          "/tools/delete",
			authorization: "Bearer abc",
			status:        http.StatusForbidden,
			want:          map[string]string{"error": "insufficient_scope", "scope": "files:delete"},
			describes:     "/tools/delete",
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			handler := c.handler
			if handler == nil {
				handler = okHandler()
			}
			path := c.path
			if path == "" {
				path = "/mcp"
			}

			response := callPath(c.guard, handler, path, c.authorization)
			if response.Code != c.status {
				t.Fatalf("status = %d, want %d", response.Code, c.status)
			}
			if strings.Contains(response.Body.String(), "served for") {
				t.Fatal("the handler ran")
			}

			challenge := response.Header().Get("WWW-Authenticate")
			params := challengeParams(t, challenge)
			for param, want := range c.want {
				if got := params[param]; got != want {
					t.Errorf("challenge = %q: %s = %q, want %q", challenge, param, got, want)
				}
			}
			for _, param := range c.absent {
				if got, present := params[param]; present {
					t.Errorf("challenge = %q carries %s=%q, want none", challenge, param, got)
				}
			}
			if c.describes == "" {
				if got, present := params["error_description"]; present {
					t.Errorf("challenge = %q describes %q, want nothing: no credential failed", challenge, got)
				}
				return
			}
			if got := params["error_description"]; !strings.Contains(got, c.describes) {
				t.Errorf("error_description = %q, want it to mention %q", got, c.describes)
			}
		})
	}
}

// A request with no credential and nothing to point it at gets the scheme on
// its own. The parameters are what a client acts on, and a resource_metadata
// naming nothing would send it to fetch an empty URL; the scope hint goes with
// it, because without a document saying where tokens come from there is no
// token request for the hint to shape.
func TestAChallengeWithNothingToPointAtIsTheBareScheme(t *testing.T) {
	g := &Guard{Verifier: stubVerifier{err: ErrNoToken}, RequiredScopes: []string{"files:read"}}

	response := call(g, okHandler(), "")
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", response.Code)
	}
	if got := response.Header().Get("WWW-Authenticate"); got != "Bearer" {
		t.Errorf("challenge = %q, want %q", got, "Bearer")
	}
}

// The description is the one part of a challenge built out of a message rather
// than out of a fixed vocabulary, so it is where a quote, a comma or a line
// break would arrive from. Quoted and escaped, none of them reaches the
// grammar: the comma does not start a parameter, the quote does not end one,
// and the line break does not become a second header.
func TestAnErrorDescriptionCannotSplitTheChallengeApart(t *testing.T) {
	nasty := fmt.Errorf("%w: the token said \"x,y\" and then a line break:\nand went on", ErrMalformedToken)

	response := call(guard(stubVerifier{err: nasty}), okHandler(), "Bearer abc")
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", response.Code)
	}

	challenge := response.Header().Get("WWW-Authenticate")
	if strings.ContainsAny(challenge, "\r\n") {
		t.Fatalf("challenge = %q carries a line break, which is a header of its own", challenge)
	}

	params := challengeParams(t, challenge)
	if params["error"] != "invalid_token" {
		t.Errorf("challenge = %q, want invalid_token to survive the description", challenge)
	}
	if params["resource_metadata"] != resource+MetadataPath {
		t.Errorf("resource_metadata = %q, want the pointer to have survived the description", params["resource_metadata"])
	}
	if got := params["error_description"]; !strings.Contains(got, `"x,y"`) {
		t.Errorf("error_description = %q, want the quoted comma to have arrived as part of the value", got)
	}
}

// Two failures carry no challenge at all, because neither is a verdict on the
// credential: a server that cannot name itself, and a server that could not
// reach the keys it would have checked against. A challenge here would tell a
// client its token is the problem and send it to fetch another one.
func TestTheFailuresThatAreNotAboutTheCredentialCarryNoChallenge(t *testing.T) {
	cases := map[string]struct {
		err    error
		status int
	}{
		"the server cannot name itself": {ErrNoResource, http.StatusInternalServerError},
		"the keys cannot be reached":    {ErrUnavailable, http.StatusServiceUnavailable},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			response := call(guard(stubVerifier{err: c.err}), okHandler(), "Bearer abc")

			if response.Code != c.status {
				t.Fatalf("status = %d, want %d", response.Code, c.status)
			}
			if challenge := response.Header().Get("WWW-Authenticate"); challenge != "" {
				t.Errorf("challenge = %q, want none", challenge)
			}
			if strings.Contains(response.Body.String(), "served for") {
				t.Fatal("the handler ran")
			}
		})
	}
}
