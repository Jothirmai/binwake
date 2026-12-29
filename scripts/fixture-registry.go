//go:build ignore

package main

import (
	"github.com/google/go-containerregistry/pkg/registry"
	"net/http"
	"os"
)

func main() {
	if err := http.ListenAndServe(os.Args[1], registry.New(registry.WithReferrersSupport(true))); err != nil {
		panic(err)
	}
}
