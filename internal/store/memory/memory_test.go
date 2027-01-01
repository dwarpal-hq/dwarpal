package memory_test

import (
	"testing"

	"github.com/dwarpal-hq/dwarpal/internal/grants/grantstest"
	"github.com/dwarpal-hq/dwarpal/internal/store/memory"
)

func TestStoreContract(t *testing.T) {
	grantstest.Run(t, func(*testing.T) grantstest.Repo { return memory.New() })
}
