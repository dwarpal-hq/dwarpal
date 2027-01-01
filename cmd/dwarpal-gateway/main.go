// Command dwarpal-gateway is a placeholder for the Dwarpal gateway. It is built
// in a later milestone (see docs/roadmap.md); for now it only reports its
// version so packaging and CI cover every binary from day one.
package main

import (
	"fmt"
	"os"

	"github.com/dwarpal-hq/dwarpal/internal/version"
)

func main() {
	fmt.Printf("dwarpal-gateway %s: not implemented yet, see docs/roadmap.md\n", version.Version)
	os.Exit(2)
}
