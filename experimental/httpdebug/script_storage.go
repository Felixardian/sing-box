package httpdebug

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/dop251/goja"
)

const scriptStorageTemporary = ".pending"

type scriptNamespace struct {
	values map[string]string
	bytes  int
}

type scriptStore struct {
	directory  string
	gate       chan struct{}
	namespaces map[string]scriptNamespace
	totalBytes int
}

type scriptStorageDocument struct {
	Version int               `json:"version"`
	Values  map[string]string `json:"values"`
}

func validateStorageNamespace(namespace string) error {
	if namespace == "" { // The shared default namespace preserves Surge key semantics.
		return nil
	}
	for i, c := range namespace {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			i > 0 && (c == '.' || c == '_' || c == '-') {
			continue
		}
		return errors.New("invalid storage_namespace: use ASCII letters, digits, dots, underscores or hyphens, starting with a letter or digit")
	}
	return nil
}

func (p *ScriptProgram) needsStorage() bool {
	return len(p.http)+len(p.stream)+len(p.tasks) > 0
}

func scriptDefaultStorageKey(source, path, reference string, resources map[string]RewriteResource) string {
	identity := source
	if reference != "" {
		resource := resources[reference]
		identity = resource.DataType + ":" + resource.Data
	}
	if path != "" {
		identity = path
	}
	sum := sha256.Sum256([]byte(identity))
	return "script." + hex.EncodeToString(sum[:])
}

// Only preparation opens storage. Config validation never reads or writes
// device data. The Store owns one shared instance across service reloads,
// including preparation while old scripts are still finishing their writes.
func openScriptStore(directory string) (*scriptStore, error) {
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return nil, err
	}
	info, err := os.Lstat(directory)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, errors.New("script storage directory must not be a symlink")
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		return nil, err
	}
	store := &scriptStore{directory: directory, gate: make(chan struct{}, 1), namespaces: make(map[string]scriptNamespace)}
	for _, entry := range entries {
		name := entry.Name()
		// A crash before rename leaves an uncommitted snapshot. Never promote
		// it to stored data or follow a symlink during recovery.
		if name == scriptStorageTemporary {
			if !entry.Type().IsRegular() {
				return nil, errors.New("invalid pending script storage file")
			}
			if err = os.Remove(filepath.Join(directory, name)); err != nil {
				return nil, err
			}
			continue
		}
		namespace := strings.TrimSuffix(name, ".json")
		if namespace == "" || !strings.HasSuffix(name, ".json") || validateStorageNamespace(namespace) != nil {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("invalid script storage namespace %q", namespace)
		}
		file, err := os.Open(filepath.Join(directory, name))
		if err != nil {
			return nil, err
		}
		data, err := io.ReadAll(file)
		file.Close()
		if err != nil {
			return nil, err
		}
		if !utf8.Valid(data) {
			return nil, fmt.Errorf("invalid script storage namespace %q", namespace)
		}
		var document struct {
			Version int                `json:"version"`
			Values  map[string]*string `json:"values"`
		}
		decoder := json.NewDecoder(bytes.NewReader(data))
		decoder.DisallowUnknownFields()
		if err = decoder.Decode(&document); err != nil {
			return nil, fmt.Errorf("read script storage namespace %q: %w", namespace, err)
		}
		if decoder.Decode(new(any)) != io.EOF || document.Version != 1 || len(document.Values) == 0 {
			return nil, fmt.Errorf("invalid script storage namespace %q", namespace)
		}
		values := make(map[string]string, len(document.Values))
		for key, value := range document.Values {
			if value == nil || validScriptStorageKey(key) != nil || !utf8.ValidString(*value) {
				return nil, fmt.Errorf("invalid script storage entry in %q", namespace)
			}
			values[key] = *value
		}
		store.totalBytes += len(data)
		store.namespaces[namespace] = scriptNamespace{values, len(data)}
	}
	return store, nil
}

func validScriptStorageKey(key string) error {
	if key == "" || !utf8.ValidString(key) {
		return errors.New("storage key must be a nonempty UTF-8 string")
	}
	return nil
}

func (s *scriptStore) lock(ctx context.Context) error {
	select {
	case s.gate <- struct{}{}:
		if err := ctx.Err(); err != nil {
			<-s.gate
			return err
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *scriptStore) read(ctx context.Context, namespace, key string) (string, bool, error) {
	if err := s.lock(ctx); err != nil {
		return "", false, err
	}
	defer func() { <-s.gate }()
	value, found := s.namespaces[namespace].values[key]
	return value, found, nil
}

// Each write commits a complete namespace before changing the cache.
// Concurrent writes to different keys never overwrite a
// stale snapshot. A read followed by a write is not a multi-operation transaction.
func (s *scriptStore) write(ctx context.Context, namespace, key string, value *string) error {
	if namespace == "" {
		return errors.New("storage requires storage_namespace")
	}
	if err := validateStorageNamespace(namespace); err != nil {
		return err
	}
	if err := validScriptStorageKey(key); err != nil {
		return err
	}
	if value != nil && !utf8.ValidString(*value) {
		return errors.New("storage value is not UTF-8")
	}
	if err := s.lock(ctx); err != nil {
		return err
	}
	defer func() { <-s.gate }()
	old := s.namespaces[namespace]
	current, found := old.values[key]
	if value == nil && !found || value != nil && found && current == *value {
		return nil
	}
	values := maps.Clone(old.values)
	if values == nil {
		values = make(map[string]string)
	}
	if value == nil {
		delete(values, key)
	} else {
		values[key] = *value
	}
	if len(values) == 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := os.Remove(filepath.Join(s.directory, namespace+".json")); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		delete(s.namespaces, namespace)
		s.totalBytes -= old.bytes
		return nil
	}
	data, err := json.Marshal(scriptStorageDocument{1, values})
	if err != nil {
		return err
	}
	nextTotal := s.totalBytes - old.bytes + len(data)
	if err = s.commit(ctx, namespace+".json", data); err != nil {
		return err
	}
	s.namespaces[namespace] = scriptNamespace{values, len(data)}
	s.totalBytes = nextTotal
	return nil
}

func (s *scriptStore) commit(ctx context.Context, name string, data []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	temporary := filepath.Join(s.directory, scriptStorageTemporary)
	file, err := os.OpenFile(temporary, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		file.Close()
		os.Remove(temporary)
	}()
	if written, err := file.Write(data); err != nil {
		return err
	} else if written != len(data) {
		return io.ErrShortWrite
	}
	if err = file.Sync(); err != nil {
		return err
	}
	if err = file.Close(); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	return os.Rename(temporary, filepath.Join(s.directory, name))
}

func installScriptStorage(vm *goja.Runtime, ctx context.Context, store *scriptStore, namespace, label string, defaultKeys ...string) {
	if namespace == "" {
		namespace = "default"
	}
	defaultKey := label
	if len(defaultKeys) > 0 {
		defaultKey = defaultKeys[0]
	}
	warned := false
	check := func() error {
		if store == nil {
			return errors.New("persistent storage requires the running local service")
		}
		return ctx.Err()
	}
	keyValue := func(value goja.Value) string {
		if missingScriptValue(value) {
			return defaultKey
		}
		if value.ExportType() != reflect.TypeFor[string]() {
			panic(vm.NewTypeError("storage key must be a string"))
		}
		key := value.String()
		if err := validScriptStorageKey(key); err != nil {
			panic(vm.NewTypeError("%s", err))
		}
		return key
	}
	_ = vm.Set("$persistentStore", map[string]any{
		"read": func(call goja.FunctionCall) goja.Value {
			key := keyValue(call.Argument(0))
			if err := check(); err != nil {
				panic(vm.NewGoError(err))
			}
			value, found, err := store.read(ctx, namespace, key)
			if err != nil {
				panic(vm.NewGoError(err))
			}
			if !found {
				return goja.Null()
			}
			return vm.ToValue(value)
		},
		"write": func(call goja.FunctionCall) goja.Value {
			key := keyValue(call.Argument(1))
			var data *string
			if value := call.Argument(0); !missingScriptValue(value) && !goja.IsNull(value) {
				var text string
				if value.ExportType() == reflect.TypeFor[string]() {
					text = value.String()
				} else if _, ok := value.(*goja.Object); ok {
					text = scriptLogValue(vm, value)
				} else {
					text = value.String()
				}
				data = &text
			}
			err := check()
			if err == nil {
				err = store.write(ctx, namespace, key, data)
			}
			if err != nil && !warned {
				warned = true
				writeLog("warn", label+": storage write failed: "+err.Error())
			}
			return vm.ToValue(err == nil)
		},
	})
}

type ScriptStorageEntry struct {
	Key   string `json:"key"`
	Value string `json:"value"`
	Bytes int    `json:"bytes"`
}

type ScriptStorageNamespaceSummary struct {
	Namespace string               `json:"namespace"`
	Bytes     int                  `json:"bytes"`
	Entries   []ScriptStorageEntry `json:"entries"`
}

func (s *scriptStore) snapshot(ctx context.Context) ([]ScriptStorageNamespaceSummary, error) {
	if err := s.lock(ctx); err != nil {
		return nil, err
	}
	defer func() { <-s.gate }()
	names := make([]string, 0, len(s.namespaces))
	for name := range s.namespaces {
		names = append(names, name)
	}
	slices.Sort(names)
	result := make([]ScriptStorageNamespaceSummary, 0, len(names))
	for _, name := range names {
		ns := s.namespaces[name]
		keys := make([]string, 0, len(ns.values))
		for key := range ns.values {
			keys = append(keys, key)
		}
		slices.Sort(keys)
		entries := make([]ScriptStorageEntry, 0, len(keys))
		for _, key := range keys {
			val := ns.values[key]
			entries = append(entries, ScriptStorageEntry{Key: key, Value: val, Bytes: len(val)})
		}
		result = append(result, ScriptStorageNamespaceSummary{
			Namespace: name,
			Bytes:     ns.bytes,
			Entries:   entries,
		})
	}
	return result, nil
}

func (s *scriptStore) deleteNamespace(ctx context.Context, namespace string) error {
	if err := validateStorageNamespace(namespace); err != nil || namespace == "" {
		return errors.New("invalid storage namespace")
	}
	if err := s.lock(ctx); err != nil {
		return err
	}
	defer func() { <-s.gate }()
	old, exists := s.namespaces[namespace]
	if !exists {
		return nil
	}
	if err := os.Remove(filepath.Join(s.directory, namespace+".json")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	delete(s.namespaces, namespace)
	s.totalBytes -= old.bytes
	return nil
}

func (s *scriptStore) clearAll(ctx context.Context) error {
	if err := s.lock(ctx); err != nil {
		return err
	}
	defer func() { <-s.gate }()
	for namespace := range s.namespaces {
		if err := os.Remove(filepath.Join(s.directory, namespace+".json")); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	clear(s.namespaces)
	s.totalBytes = 0
	return nil
}

func openStorageForManagement(directory string) (*scriptStore, bool, error) {
	storageDir := filepath.Join(directory, "script-storage")
	managerMu.Lock()
	defer managerMu.Unlock()
	if store != nil && store.scriptStorage != nil && filepath.Clean(store.scriptStorage.directory) == filepath.Clean(storageDir) {
		return store.scriptStorage, true, nil
	}
	info, err := os.Lstat(storageDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	if !info.IsDir() {
		return nil, false, errors.New("script storage directory must not be a symlink")
	}
	loaded, err := openScriptStore(storageDir)
	if err != nil {
		return nil, false, err
	}
	if store != nil && filepath.Clean(store.directory) == filepath.Clean(directory) {
		store.scriptStorage = loaded
	}
	return loaded, false, nil
}

func ListScriptStorage(directory string) ([]ScriptStorageNamespaceSummary, error) {
	s, _, err := openStorageForManagement(directory)
	if err != nil || s == nil {
		return []ScriptStorageNamespaceSummary{}, err
	}
	return s.snapshot(context.Background())
}

func DeleteScriptStorage(directory, namespace, key string) error {
	s, _, err := openStorageForManagement(directory)
	if err != nil || s == nil {
		return err
	}
	if key == "" {
		return s.deleteNamespace(context.Background(), namespace)
	}
	return s.write(context.Background(), namespace, key, nil)
}

func ClearScriptStorage(directory string) error {
	s, _, err := openStorageForManagement(directory)
	if err != nil || s == nil {
		return err
	}
	return s.clearAll(context.Background())
}
