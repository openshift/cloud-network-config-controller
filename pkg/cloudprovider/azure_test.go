package cloudprovider

import (
	"fmt"
	"net"
	"reflect"
	"testing"
)

func batchTestEntry(op, ip string) ipBatchEntry {
	return ipBatchEntry{ip: net.ParseIP(ip), done: make(chan error, 1), op: op}
}

func drainQueueIPs(batch []ipBatchEntry) []string {
	ips := make([]string, len(batch))
	for i, e := range batch {
		ips[i] = e.ip.String()
	}
	return ips
}

func TestAzureBatchQueuePerNodeIsolation(t *testing.T) {
	q := newAzureBatchQueue()
	q.enqueue("node1", batchTestEntry(batchOpAssign, "10.0.0.1"))
	q.enqueue("node2", batchTestEntry(batchOpAssign, "10.0.0.2"))

	batch := q.take("node1")
	if got := drainQueueIPs(batch); !reflect.DeepEqual([]string{"10.0.0.1"}, got) {
		t.Fatalf("node1 batch mismatch: %v", got)
	}

	batch = q.take("node2")
	if got := drainQueueIPs(batch); !reflect.DeepEqual([]string{"10.0.0.2"}, got) {
		t.Fatalf("node2 batch mismatch: %v", got)
	}

	if got := q.take("node1"); got != nil {
		t.Fatalf("expected empty node1 queue, got %v", drainQueueIPs(got))
	}
	if got := q.take("node2"); got != nil {
		t.Fatalf("expected empty node2 queue, got %v", drainQueueIPs(got))
	}
}

func TestAzureBatchQueuePreservesArrivalOrderAcrossOps(t *testing.T) {
	q := newAzureBatchQueue()
	q.enqueue("node1", batchTestEntry(batchOpRelease, "10.0.0.1"))
	q.enqueue("node1", batchTestEntry(batchOpAssign, "10.0.0.1"))
	q.enqueue("node1", batchTestEntry(batchOpRelease, "10.0.0.2"))

	batch := q.take("node1")
	got := []string{}
	for _, e := range batch {
		got = append(got, fmt.Sprintf("%s:%s", e.op, e.ip))
	}
	want := []string{"release:10.0.0.1", "assign:10.0.0.1", "release:10.0.0.2"}
	if !reflect.DeepEqual(want, got) {
		t.Fatalf("want %v, got %v", want, got)
	}
}

func TestAzureBatchQueueSplitsOver255(t *testing.T) {
	q := newAzureBatchQueue()
	for i := 0; i < 300; i++ {
		q.enqueue("node1", batchTestEntry(batchOpAssign, fmt.Sprintf("10.0.%d.%d", i/256, i%256)))
	}

	first := q.take("node1")
	if len(first) != 255 {
		t.Fatalf("want 255 entries, got %d", len(first))
	}

	rest := q.take("node1")
	if len(rest) != 45 {
		t.Fatalf("want 45 entries, got %d", len(rest))
	}
	if got := q.take("node1"); got != nil {
		t.Fatalf("expected nil queue, got %d entries", len(got))
	}
}

func TestAzureBatchQueueMapCleanupOnEmpty(t *testing.T) {
	q := newAzureBatchQueue()
	q.enqueue("node1", batchTestEntry(batchOpAssign, "10.0.0.1"))
	q.take("node1")
	if _, ok := q.pending["node1"]; ok {
		t.Fatalf("expected node1 to be removed from pending map")
	}
}

func TestAzureBatchQueueDrainAll(t *testing.T) {
	q := newAzureBatchQueue()
	q.enqueue("node1", batchTestEntry(batchOpAssign, "10.0.0.1"))
	q.enqueue("node1", batchTestEntry(batchOpRelease, "10.0.0.2"))
	q.enqueue("node2", batchTestEntry(batchOpAssign, "10.0.0.3"))

	drained := q.drainAll("node1")
	if len(drained) != 2 {
		t.Fatalf("want 2 drained entries, got %d", len(drained))
	}
	if _, ok := q.pending["node1"]; ok {
		t.Fatalf("expected node1 to be removed")
	}

	rest := q.drainAll("node2")
	if len(rest) != 1 || rest[0].ip.String() != "10.0.0.3" {
		t.Fatalf("node2 entries not untouched: %v", rest)
	}
}

func TestConsecutiveRuns(t *testing.T) {
	entries := []ipBatchEntry{
		batchTestEntry(batchOpAssign, "10.0.0.1"),
		batchTestEntry(batchOpAssign, "10.0.0.2"),
		batchTestEntry(batchOpRelease, "10.0.0.3"),
		batchTestEntry(batchOpAssign, "10.0.0.4"),
	}
	runs := consecutiveRuns(entries)
	if len(runs) != 3 {
		t.Fatalf("want 3 runs, got %d", len(runs))
	}
	if len(runs[0]) != 2 || runs[0][0].op != batchOpAssign {
		t.Fatalf("run 0 wrong: %v", runs[0])
	}
	if len(runs[1]) != 1 || runs[1][0].op != batchOpRelease {
		t.Fatalf("run 1 wrong: %v", runs[1])
	}
	if len(runs[2]) != 1 || runs[2][0].op != batchOpAssign {
		t.Fatalf("run 2 wrong: %v", runs[2])
	}
}
