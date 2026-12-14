package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestForwardRequestPropagatesCancellation(t *testing.T) {
	received := make(chan struct{})
	leaderCanceled := make(chan struct{})
	leader := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(received)
		select {
		case <-r.Context().Done():
			close(leaderCanceled)
		case <-time.After(10 * time.Second):
			w.WriteHeader(http.StatusCreated)
		}
	}))
	t.Cleanup(leader.Close)

	leaderURL, err := url.Parse(leader.URL)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/certificate", nil).WithContext(ctx)
	req.Host = "follower:" + leaderURL.Port()

	forwarded := make(chan struct{})
	rec := httptest.NewRecorder()
	go func() {
		defer close(forwarded)
		forwardRequest(logger, leader.Client(), leaderURL.Hostname(), rec, req)
	}()

	select {
	case <-received:
	case <-time.After(5 * time.Second):
		require.FailNow(t, "the leader never received the forwarded request")
	}
	cancel() // the client gives up

	select {
	case <-leaderCanceled:
	case <-time.After(5 * time.Second):
		require.FailNow(t, "the leader request was not canceled")
	}
	select {
	case <-forwarded:
	case <-time.After(5 * time.Second):
		require.FailNow(t, "forwardRequest did not return")
	}
	assert.Equal(t, http.StatusBadGateway, rec.Code)
}
