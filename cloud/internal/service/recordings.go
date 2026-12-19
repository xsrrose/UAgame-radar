package service

// Recording is deliberately independent of the decoder and its realtime queue.
// Raw game material stays in private server files; only rendered frames can be
// downloaded by the card owner. Never use a card string as a file name.
import (
	"compress/gzip"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

const recordingQueueBytes = 8 << 20

type recordingInfo struct {
	ID      string     `json:"id"`
	Room    string     `json:"room"`
	Started time.Time  `json:"started_at"`
	Updated time.Time  `json:"updated_at"`
	Ended   *time.Time `json:"ended_at,omitempty"`
	State   string     `json:"state"`
	Matches []string   `json:"matches"`
	Batches uint64     `json:"batches"`
	Frames  uint64     `json:"frames"`
	Dropped uint64     `json:"dropped"`
	Bytes   int64      `json:"bytes"`
	Error   string     `json:"error,omitempty"`
}

type recordingStore struct {
	root     string
	limit    int64
	used     atomic.Int64
	mu       sync.Mutex
	closed   bool
	sessions map[*captureRecording]bool
}

type recordingItem struct {
	kind string
	at   time.Time
	data []byte
}
type captureRecording struct {
	store   *recordingStore
	owner   string
	info    recordingInfo // writer goroutine only
	mu      sync.Mutex
	closed  bool
	queue   chan recordingItem
	done    chan struct{}
	queued  atomic.Int64
	dropped atomic.Uint64
}

func newRecordingStore(root string, limit int64) (*recordingStore, error) {
	if root == "" {
		return nil, nil
	}
	if limit <= 0 {
		return nil, errors.New("recording quota must be positive")
	}
	if err := os.MkdirAll(root, 0700); err != nil {
		return nil, err
	}
	s := &recordingStore{root: root, limit: limit, sessions: make(map[*captureRecording]bool)}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&os.ModeSymlink != 0 {
			return errors.New("symlink in recording store")
		}
		if d.IsDir() {
			return nil
		}
		stat, err := d.Info()
		if err != nil {
			return err
		}
		s.used.Add(stat.Size())
		// A crash leaves a recoverable gzip prefix, never a falsely complete replay.
		if d.Name() == "index.json" {
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			var info recordingInfo
			if json.Unmarshal(b, &info) == nil && info.Ended == nil {
				info.State, info.Error = "incomplete", "server_interrupted"
				now := time.Now().UTC()
				info.Ended = &now
				return writeRecordingIndex(filepath.Dir(path), info)
			}
		}
		return nil
	})
	return s, err
}

func (s *recordingStore) start(license, room string) *captureRecording {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	r := &captureRecording{store: s, owner: hash(license), queue: make(chan recordingItem, 256), done: make(chan struct{}),
		info: recordingInfo{ID: randomToken()[:32], Room: room, Started: time.Now().UTC(), State: "recording", Matches: []string{}}}
	s.sessions[r] = true
	go r.run()
	return r
}

func (r *captureRecording) submit(kind string, b []byte) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}
	n := int64(len(b))
	if r.queued.Load()+n > recordingQueueBytes {
		r.drop()
		return
	}
	r.queued.Add(n)
	select {
	case r.queue <- recordingItem{kind: kind, at: time.Now().UTC(), data: append([]byte(nil), b...)}:
	default:
		r.queued.Add(-n)
		r.drop()
	}
}
func (r *captureRecording) drop() {
	if r.dropped.Add(1) == 1 {
		log.Print("recording queue full; replay marked incomplete, realtime continues")
	}
}
func (r *captureRecording) close() {
	if r == nil {
		return
	}
	r.mu.Lock()
	if !r.closed {
		r.closed = true
		close(r.queue)
	}
	r.mu.Unlock()
}
func (s *recordingStore) close() {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.closed = true
	active := make([]*captureRecording, 0, len(s.sessions))
	for r := range s.sessions {
		active = append(active, r)
		r.close()
	}
	s.mu.Unlock()
	for _, r := range active {
		<-r.done
	}
}

// Count actual compressed bytes against the shared quota, including concurrent
// rooms. A full disk/quota stops recording, never the live ingest connection.
type recordingSink struct {
	file  *os.File
	store *recordingStore
	info  *recordingInfo
}

func (w recordingSink) Write(p []byte) (int, error) {
	for {
		u := w.store.used.Load()
		if int64(len(p)) > w.store.limit-u {
			return 0, errors.New("recording quota reached")
		}
		if w.store.used.CompareAndSwap(u, u+int64(len(p))) {
			break
		}
	}
	n, err := w.file.Write(p)
	w.store.used.Add(int64(n - len(p)))
	w.info.Bytes += int64(n)
	return n, err
}
func writeRecordingIndex(dir string, info recordingInfo) error {
	b, err := json.Marshal(info)
	if err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(dir, "index.json.tmp"), b, 0600); err != nil {
		return err
	}
	return os.Rename(filepath.Join(dir, "index.json.tmp"), filepath.Join(dir, "index.json"))
}

func (r *captureRecording) run() {
	defer close(r.done)
	defer func() { r.store.mu.Lock(); delete(r.store.sessions, r); r.store.mu.Unlock() }()
	dir := filepath.Join(r.store.root, r.owner, r.info.ID)
	var files []*os.File
	streams := map[string]*gzip.Writer{}
	created, failed := false, false
	fail := func(code string) {
		if !failed {
			log.Printf("recording stopped: %s; realtime continues", code)
		}
		failed = true
		r.info.State = "incomplete"
		r.info.Error = code
	}
	flush := func() {
		if !created {
			return
		}
		if !failed {
			for _, z := range streams {
				if z.Flush() != nil {
					fail("storage_write_failed")
					break
				}
			}
			for _, f := range files {
				if f.Sync() != nil {
					fail("storage_sync_failed")
					break
				}
			}
		}
		r.info.Updated = time.Now().UTC()
		r.info.Dropped = r.dropped.Load()
		if err := writeRecordingIndex(dir, r.info); err != nil {
			fail("index_write_failed")
		}
	}
	defer func() {
		for _, z := range streams {
			if z.Close() != nil {
				fail("storage_close_failed")
			}
		}
		for _, f := range files {
			if f.Sync() != nil {
				fail("storage_sync_failed")
			}
			if f.Close() != nil {
				fail("storage_close_failed")
			}
		}
		if !created {
			return
		}
		now := time.Now().UTC()
		r.info.Updated = now
		r.info.Ended = &now
		r.info.Dropped = r.dropped.Load()
		if r.info.Dropped > 0 {
			r.info.State = "incomplete"
			if r.info.Error == "" {
				r.info.Error = "queue_overflow"
			}
		}
		if !failed && r.info.Dropped == 0 {
			r.info.State = "complete"
		}
		if err := writeRecordingIndex(dir, r.info); err != nil {
			log.Print("recording final index write failed")
		}
	}()
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-tick.C:
			flush()
		case item, ok := <-r.queue:
			if !ok {
				return
			}
			r.queued.Add(-int64(len(item.data)))
			if failed {
				r.dropped.Add(1)
				continue
			}
			// Idle decoder ticks alone are not a match recording.
			if !created && item.kind == "frames" {
				var frame struct {
					Match string `json:"matchId"`
				}
				if json.Unmarshal(item.data, &frame) != nil || frame.Match == "" {
					continue
				}
			}
			if !created {
				if err := os.MkdirAll(dir, 0700); err != nil {
					fail("directory_create_failed")
					continue
				}
				created = true
				if err := writeRecordingIndex(dir, r.info); err != nil {
					fail("index_write_failed")
					continue
				}
				if r.store.used.Load() >= r.store.limit {
					fail("quota_reached")
					continue
				}
			}
			z := streams[item.kind]
			if z == nil {
				f, err := os.OpenFile(filepath.Join(dir, item.kind+".jsonl.gz"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
				if err != nil {
					fail("file_create_failed")
					continue
				}
				files = append(files, f)
				z, _ = gzip.NewWriterLevel(recordingSink{f, r.store, &r.info}, gzip.BestSpeed)
				streams[item.kind] = z
			}
			line, err := json.Marshal(struct {
				At   time.Time       `json:"at"`
				Data json.RawMessage `json:"data"`
			}{item.at, item.data})
			if err != nil {
				r.drop()
				continue
			}
			if _, err = z.Write(append(line, '\n')); err != nil {
				fail("storage_write_failed")
				continue
			}
			if item.kind == "events" {
				r.info.Batches++
			} else {
				r.info.Frames++
				var frame struct {
					Match string `json:"matchId"`
				}
				if json.Unmarshal(item.data, &frame) == nil && frame.Match != "" && len(frame.Match) <= 128 && len(r.info.Matches) < 128 {
					found := false
					for _, m := range r.info.Matches {
						if m == frame.Match {
							found = true
							break
						}
					}
					if !found {
						r.info.Matches = append(r.info.Matches, frame.Match)
					}
				}
			}
		}
	}
}

// Authorize by the current card, never by a client-provided room/license path.
func (s *Service) recordingOwner(w http.ResponseWriter, r *http.Request) (string, bool) {
	ss, ok := s.auth(r)
	if !ok {
		http.Error(w, "login required", 401)
		return "", false
	}
	if ss.Share || ss.Role != "viewer" {
		http.Error(w, "card owner required", 403)
		return "", false
	}
	if ss.Anonymous {
		s.mu.Lock()
		rm := s.rooms[ss.Room]
		owner := ""
		if rm != nil {
			owner = hash(rm.LicenseID)
		}
		s.mu.Unlock()
		if owner != "" {
			return owner, true
		}
		http.Error(w, "room expired", 401)
		return "", false
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	l, err := s.cfg.Provider.Verify(ctx, ss.Card)
	if err != nil {
		if errors.Is(err, ErrRejected) {
			http.Error(w, "license rejected", 401)
		} else {
			http.Error(w, "verification unavailable", 503)
		}
		return "", false
	}
	s.mu.Lock()
	rm := s.rooms[ss.Room]
	valid := rm != nil && rm.LicenseID == l.ID && !l.Disabled && l.Expires.After(time.Now()) && rm.Expires.After(time.Now())
	s.mu.Unlock()
	if !valid {
		http.Error(w, "license rejected", 401)
		return "", false
	}
	return hash(l.ID), true
}
func (s *Service) listRecordings(w http.ResponseWriter, r *http.Request) {
	owner, ok := s.recordingOwner(w, r)
	if !ok {
		return
	}
	rows := []recordingInfo{}
	if s.recordings != nil {
		dir := filepath.Join(s.recordings.root, owner)
		entries, err := os.ReadDir(dir)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			http.Error(w, "recordings unavailable", 503)
			return
		}
		for _, entry := range entries {
			if !entry.IsDir() || !validRecordingID(entry.Name()) {
				continue
			}
			b, err := os.ReadFile(filepath.Join(dir, entry.Name(), "index.json"))
			if err != nil {
				continue
			}
			var v recordingInfo
			if json.Unmarshal(b, &v) == nil && v.ID == entry.Name() {
				rows = append(rows, v)
			}
		}
		sort.Slice(rows, func(i, j int) bool { return rows[i].Started.After(rows[j].Started) })
	}
	writeJSON(w, 200, map[string]any{"enabled": s.recordings != nil, "recordings": rows})
}
func validRecordingID(id string) bool {
	b, err := hex.DecodeString(id)
	return err == nil && len(id) == 32 && len(b) == 16
}
func (s *Service) downloadRecording(w http.ResponseWriter, r *http.Request) {
	owner, ok := s.recordingOwner(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if s.recordings == nil || !validRecordingID(id) {
		http.NotFound(w, r)
		return
	}
	dir := filepath.Join(s.recordings.root, owner, id)
	b, err := os.ReadFile(filepath.Join(dir, "index.json"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	var info recordingInfo
	if json.Unmarshal(b, &info) != nil || info.ID != id {
		http.NotFound(w, r)
		return
	}
	if info.Ended == nil {
		http.Error(w, "recording still active", 409)
		return
	}
	f, err := os.Open(filepath.Join(dir, "frames.jsonl.gz"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	stat, err := f.Stat()
	if err != nil {
		http.Error(w, "recording unavailable", 503)
		return
	}
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="radar-%s.jsonl.gz"`, id))
	// No raw event download route: events may contain match decryption material.
	http.ServeContent(w, r, "frames.jsonl.gz", stat.ModTime(), io.NewSectionReader(f, 0, stat.Size()))
}
