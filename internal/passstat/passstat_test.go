package passstat

import (
	"sync"
	"testing"
	"time"
)

func TestTakeReportsAndResets(t *testing.T) {
	Take()
	Record(2 * time.Millisecond)
	Record(5 * time.Millisecond)
	Record(time.Millisecond)
	n, most := Take()
	if n != 3 || most != 5*time.Millisecond {
		t.Fatalf("Take() = %d, %v", n, most)
	}
	if n, most = Take(); n != 0 || most != 0 {
		t.Fatalf("after reset Take() = %d, %v", n, most)
	}
}

func TestRecordConcurrent(t *testing.T) {
	Take()
	var wg sync.WaitGroup
	for i := 1; i <= 50; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			Record(time.Duration(i) * time.Microsecond)
		}(i)
	}
	wg.Wait()
	n, most := Take()
	if n != 50 || most != 50*time.Microsecond {
		t.Fatalf("Take() = %d, %v", n, most)
	}
}
