package mcpaudience

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// A client retrying one invented key id gets one fetch out of the issuer, not
// one per interval, so the attempt is still there for a rotation to spend.
func TestAnInventedKeyIDSpendsTheFloorOncePerKidAndNotPerToken(t *testing.T) {
	s := newSigner(t)
	issuer := newKeyServer(t, rsaJWK("rsa-1", &s.rsaKey.PublicKey))

	clock := now
	set := &JWKS{URL: issuer.url, MinRefresh: time.Minute, Now: func() time.Time { return clock }}

	for i := 0; i < 5; i++ {
		clock = now.Add(time.Duration(i) * 2 * time.Minute)
		_, err := set.Key(context.Background(), "invented")
		if err == nil {
			t.Fatal("a key id nobody published was answered with a key")
		}
		if errors.Is(err, ErrKeySetCoolingDown) {
			t.Errorf("err = %v, want the verdict its own fetch reached rather than the floor", err)
		}
	}
	if got := issuer.count(); got != 1 {
		t.Fatalf("the issuer was asked %d times for one invented key id, want once", got)
	}

	// The last repeat was at this same instant and left the attempt unspent.
	issuer.publish(rsaJWK("rsa-1", &s.rsaKey.PublicKey), rsaJWK("rsa-2", &s.rsaKey.PublicKey))
	if _, err := set.Key(context.Background(), "rsa-2"); err != nil {
		t.Fatalf("a rotation was held off by a key id already known to be absent: %v", err)
	}
	if got := issuer.count(); got != 2 {
		t.Fatalf("the issuer was asked %d times, want the rotation to have fetched", got)
	}

	// That fetch replaced the copy the refusal was based on, so the same key id
	// may ask once more.
	clock = clock.Add(time.Minute)
	if _, err := set.Key(context.Background(), "invented"); err == nil {
		t.Fatal("a key id nobody published was answered with a key")
	}
	if got := issuer.count(); got != 3 {
		t.Errorf("the issuer was asked %d times, want the refusal to have expired with the refresh", got)
	}
}

// A key id the floor declined to fetch for has had no verdict, and the error
// says so and for how long.
func TestAFloorRefusalNamesItselfAndTheTimeLeft(t *testing.T) {
	s := newSigner(t)
	issuer := newKeyServer(t, rsaJWK("rsa-1", &s.rsaKey.PublicKey))

	clock := now
	set := &JWKS{URL: issuer.url, MinRefresh: time.Minute, Now: func() time.Time { return clock }}
	if _, err := set.Key(context.Background(), "rsa-1"); err != nil {
		t.Fatal(err)
	}

	clock = now.Add(10 * time.Second)
	_, err := set.Key(context.Background(), "rsa-2")
	if !errors.Is(err, ErrKeySetCoolingDown) {
		t.Fatalf("err = %v, want ErrKeySetCoolingDown", err)
	}
	if errors.Is(err, ErrBadSignature) {
		t.Errorf("err = %v, want nothing about a signature nobody checked", err)
	}
	if got := RetryAfter(err); got != 50*time.Second {
		t.Errorf("RetryAfter = %s, want the 50s left on the floor", got)
	}

	// Being declined is not being absent: once the floor lapses it may ask.
	issuer.publish(rsaJWK("rsa-1", &s.rsaKey.PublicKey), rsaJWK("rsa-2", &s.rsaKey.PublicKey))
	clock = now.Add(time.Minute)
	if _, err := set.Key(context.Background(), "rsa-2"); err != nil {
		t.Errorf("a key id the floor declined was remembered as absent: %v", err)
	}

	if got := RetryAfter(errors.New("no wait in here")); got != 0 {
		t.Errorf("RetryAfter = %s for an error that names no wait, want 0", got)
	}
}

// The copy in memory already says why this key cannot be used, so the floor has
// no part in the refusal.
func TestAnUnusableKeyIDIsRefusedWithItsReasonWhileTheFloorIsHeld(t *testing.T) {
	s := newSigner(t)
	issuer := newKeyServer(t,
		rsaJWK("rsa-1", &s.rsaKey.PublicKey),
		map[string]any{"kty": "oct", "kid": "shared", "k": "c2VjcmV0"})
	set := &JWKS{URL: issuer.url, MinRefresh: time.Minute, Now: func() time.Time { return now }}
	if _, err := set.Key(context.Background(), "rsa-1"); err != nil {
		t.Fatal(err)
	}

	_, err := set.Key(context.Background(), "shared")
	if err == nil || !strings.Contains(err.Error(), "symmetric") {
		t.Fatalf("err = %v, want the reason the key was dropped", err)
	}
	if errors.Is(err, ErrKeySetCoolingDown) {
		t.Errorf("err = %v, want a verdict rather than the floor", err)
	}
	if got := issuer.count(); got != 1 {
		t.Errorf("the issuer was asked %d times, want the copy in memory to have answered", got)
	}
}
