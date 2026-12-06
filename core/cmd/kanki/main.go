// Command kanki runs the core from a shell, for testing on a computer.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	core "kanki/core"
)

func main() {
	reg := flag.String("register", "", "make an account: wg or masque")
	out := flag.String("out", "account.json", "account file")
	proxy := flag.String("proxy", "", "upstream proxy (socks5:// or http://)")
	flag.Parse()
	if *reg != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		ctx = core.WithNet(ctx, core.Outbound{Proxy: *proxy}, core.APIOpts{})
		a, err := core.Register(ctx, *reg, *out, "", "")
		fmt.Print(core.DrainLog() + "\n")
		if err != nil {
			fmt.Println("error:", err)
			os.Exit(1)
		}
		fmt.Println("ok", a.Kind, a.V4, a.V6, a.EndpointV4, a.EndpointV6)
		return
	}
	flag.Usage()
}
