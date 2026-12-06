package connector

// Chunk is a run of consecutive items [From, To) that one request carries.
// An item that cannot be sent in any request is a chunk of its own with
// Oversize set; the target drops it and says so.
type Chunk struct {
	From, To int
	Oversize bool
}

// Chunks groups items of the given encoded sizes, in order, into requests: a
// request has at most maxItems items and at most limit bytes, counting fixed
// bytes for the request itself (brackets, an envelope) and perItem bytes for
// each item (a separator). A limit of 0 is no limit on bytes; maxItems 0 is no
// limit on the count.
func Chunks(sizes []int, fixed, perItem, limit, maxItems int) []Chunk {
	var out []Chunk
	start, total := 0, fixed
	flush := func(end int) {
		if end > start {
			out = append(out, Chunk{From: start, To: end})
		}
		start, total = end, fixed
	}
	for i, n := range sizes {
		need := n + perItem
		if limit > 0 && fixed+need > limit {
			flush(i)
			out = append(out, Chunk{From: i, To: i + 1, Oversize: true})
			start = i + 1
			continue
		}
		if (limit > 0 && total+need > limit) || (maxItems > 0 && i-start >= maxItems) {
			flush(i)
		}
		total += need
	}
	flush(len(sizes))
	return out
}
