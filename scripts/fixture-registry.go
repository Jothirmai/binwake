//go:build ignore
package main
import (
 "net/http"
 "os"
 "github.com/google/go-containerregistry/pkg/registry"
)
func main(){if err:=http.ListenAndServe(os.Args[1],registry.New());err!=nil{panic(err)}}
