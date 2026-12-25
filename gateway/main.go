// Local-only Coraza exercise with a synthetic header and no upstream destination.
package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"time"

	"github.com/corazawaf/coraza/v3"
	corazhttp "github.com/corazawaf/coraza/v3/http"
	"github.com/corazawaf/coraza/v3/types"
)

type event struct {
	ID       string   `json:"unique_id"`
	At       int64    `json:"time_stamp"`
	Messages []string `json:"messages"`
}

func main() {
	alerts := make(chan event, 2)
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(`
SecRuleEngine On
SecRule REQUEST_HEADERS:X-Lab-Marker "@streq review" "id:10001,phase:1,deny,log,status:403,msg:'lab receipt'"
`).WithErrorCallback(func(match types.MatchedRule) {
		alerts <- event{match.TransactionID(), time.Now().Unix(), []string{match.Message()}}
	}))
	if err != nil {
		panic(err)
	}
	server := httptest.NewTLSServer(corazhttp.WrapHandler(waf, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})))
	defer server.Close()
	client := server.Client()
	client.Timeout = 3 * time.Second
	for _, test := range []struct {
		marker string
		status int
	}{{"normal", 204}, {"review", 403}} {
		req, err := http.NewRequest("GET", server.URL, nil)
		if err != nil {
			panic(err)
		}
		req.Header.Set("X-Lab-Marker", test.marker)
		res, err := client.Do(req)
		if err != nil {
			panic(err)
		}
		res.Body.Close()
		if res.StatusCode != test.status {
			panic("unexpected policy result")
		}
	}
	select {
	case a := <-alerts:
		if a.ID == "" || a.Messages[0] != "lab receipt" {
			panic("missing audit receipt")
		}
		if err := json.NewEncoder(os.Stdout).Encode(map[string]event{"transaction": a}); err != nil {
			panic(err)
		}
	case <-time.After(time.Second):
		panic("missing Coraza audit event")
	}
}
