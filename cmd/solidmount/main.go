package main

import (
	"fmt"
	"os"

	"solidmount/internal/gui"
)

func main() {
	if err := gui.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "SolidMount GUI error: %v\n", err)
		os.Exit(1)
	}
}
