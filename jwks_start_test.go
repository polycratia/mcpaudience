package mcpaudience

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// The ticker belongs to the context it was started with, so a server that is
// already shutting down does not acquire a goroutine asking its issuer for keys
// once a period. What the schedule is not is a prerequisite: the request path
// still fetches on demand, so a cache whose ticker never ran answers anyway.
func TestStartOnAContextThatIsAlreadyDoneNeverAsksTheIssuer(t *testing.T) {
	s := newSigner(t)
	issuer := newKeyServer(t, rsaJWK("rsa-1", &s.rsaKey.PublicKey))

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	set := &JWKS{URL: issuer.url, Now: func() time.Time { return now }}
	stop, err := set.Start(ctx, 10*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	stop()
	stop() // stopping a ticker that stopped itself is a double defer, not a panic

	time.Sleep(50 * time.Millisecond)
	if got := issuer.count(); got != 0 {
		t.Errorf("the issuer was asked %d times by a ticker started on a cancelled context, want none", got)
	}

	if _, err := set.Key(context.Background(), "rsa-1"); err != nil {
		t.Errorf("the request path did not fetch for a cache whose ticker never ran: %v", err)
	}
	if got := issuer.count(); got != 1 {
		t.Errorf("the issuer was asked %d times by the request path, want once", got)
	}
}

// stop cancels the fetch in flight rather than waiting for the issuer to
// finish answering it. An issuer that has stopped answering but not closed the
// connection is exactly when a server is being shut down, and a stop that
// waited there would hold the shutdown open for the client's whole timeout.
func TestStopCancelsAFetchInFlightRatherThanWaitingForTheIssuer(t *testing.T) {
	arrived := make(chan struct{}, 1)
	release := make(chan struct{})
	issuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case arrived <- struct{}{}:
		default:
		}
		<-release
	}))
	defer issuer.Close()
	defer close(release)

	set := &JWKS{URL: issuer.URL, Now: func() time.Time { return now }}
	stop, err := set.Start(context.Background(), 10*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}

	select {
	case <-arrived:
	case <-time.After(10 * time.Second):
		stop()
		t.Fatal("the ticker never asked the issuer for the key set")
	}

	returned := make(chan struct{})
	go func() {
		stop()
		close(returned)
	}()
	select {
	case <-returned:
	case <-time.After(10 * time.Second):
		t.Fatal("stop is still waiting for an issuer that is holding the request open")
	}
}

// A tick that failed is the one a schedule exists for, so it is not the end of
// the schedule: the ticker goes on, and the fetch that finds the issuer back
// puts the set in memory without a token having to ask for it.
func TestATickThatFailedDoesNotStopTheSchedule(t *testing.T) {
	s := newSigner(t)
	issuer := newKeyServer(t, rsaJWK("rsa-1", &s.rsaKey.PublicKey))
	issuer.fail(http.StatusInternalServerError)

	fetches := make(chan KeySetRefresh, 64)
	set := &JWKS{
		URL:        issuer.url,
		MinRefresh: time.Hour,
		Now:        func() time.Time { return now },
		OnRefresh: func(r KeySetRefresh) {
			// Never blocking: a callback waiting on this test would hold the
			// ticker goroutine that stop() waits for.
			select {
			case fetches <- r:
			default:
			}
		},
	}

	stop, err := set.Start(context.Background(), 10*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()

	next := func() KeySetRefresh {
		t.Helper()
		select {
		case fetch := <-fetches:
			return fetch
		case <-time.After(10 * time.Second):
			t.Fatal("the ticker stopped fetching")
			return KeySetRefresh{}
		}
	}

	for i := 0; i < 2; i++ {
		if fetch := next(); fetch.Err == nil {
			t.Fatalf("fetch = %+v, want the failure the issuer answered with", fetch)
		}
	}

	issuer.fail(http.StatusOK)
	for {
		fetch := next()
		if fetch.Err != nil {
			continue // a tick that went out before the issuer came back
		}
		if fetch.KeyID != "" {
			t.Errorf("KeyID = %q, want none: no token asked for a scheduled fetch", fetch.KeyID)
		}
		if len(fetch.KeyIDs) != 1 || fetch.KeyIDs[0] != "rsa-1" {
			t.Fatalf("fetch = %+v, want the set the issuer came back with", fetch)
		}
		break
	}

	if _, err := set.Key(context.Background(), "rsa-1"); err != nil {
		t.Errorf("the key the recovered tick fetched is not held: %v", err)
	}
}

// A scheduled fetch that failed spends the interval like any other attempt, and
// says so: the failure names the whole interval, and a token arriving behind it
// is told what is left of it rather than a fixed guess. A client given the
// wrong figure comes back inside the interval and is declined again.
func TestAScheduledRefreshThatFailedNamesTheWaitItIsHolding(t *testing.T) {
	issuer := newKeyServer(t)
	issuer.fail(http.StatusInternalServerError)

	clock := now
	set := &JWKS{URL: issuer.url, MinRefresh: time.Minute, Now: func() time.Time { return clock }}

	err := set.Refresh(context.Background())
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("err = %v, want ErrUnavailable", err)
	}
	var waiter retryWaiter
	if !errors.As(err, &waiter) {
		t.Fatalf("err = %v, want it to name the wait the cache is holding", err)
	}
	if waiter.RetryAfter() != time.Minute {
		t.Errorf("RetryAfter = %s, want the whole interval the attempt spent", waiter.RetryAfter())
	}

	// The attempt the scheduled fetch recorded is what the request path reads.
	clock = now.Add(20 * time.Second)
	_, keyErr := set.Key(context.Background(), "rsa-1")
	if !errors.Is(keyErr, ErrUnavailable) {
		t.Fatalf("err = %v, want ErrUnavailable with no set held", keyErr)
	}
	if got := issuer.count(); got != 1 {
		t.Errorf("the issuer was asked %d times inside the interval the scheduled fetch spent, want once", got)
	}
	if !errors.As(keyErr, &waiter) {
		t.Fatalf("err = %v, want it to name what is left of the interval", keyErr)
	}
	if waiter.RetryAfter() != 40*time.Second {
		t.Errorf("RetryAfter = %s, want the 40s left of the interval", waiter.RetryAfter())
	}
}

// A cache with no key set URL is refused on every path into it, and before any
// request: a ticker that fails quietly once a period is a misconfiguration
// nobody finds until a rotation.
func TestACacheWithNoKeySetURLIsRefusedOnEveryPathIntoIt(t *testing.T) {
	set := &JWKS{}

	if err := set.Refresh(context.Background()); err == nil || !strings.Contains(err.Error(), "no key set URL") {
		t.Errorf("Refresh err = %v, want a refusal that names the missing URL", err)
	}
	stop, err := set.Start(context.Background(), time.Minute)
	if err == nil {
		stop()
		t.Error("a ticker was started against a cache with no key set URL")
	} else if !strings.Contains(err.Error(), "no key set URL") {
		t.Errorf("Start err = %v, want a refusal that names the missing URL", err)
	}
	if _, err := set.Key(context.Background(), "rsa-1"); err == nil {
		t.Error("a key was looked up in a cache with no key set URL")
	}
}
